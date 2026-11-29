//! Runtime control for transaction pooling: the client and server registry,
//! per-database statistics, pause and shutdown gates, and the admin console.
//!
//! Every value reported here comes from live state. A SHOW command reads the
//! registry when it runs, so nothing is cached or synthesized.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::io::{AsyncWriteExt, split};
use tokio::sync::{Notify, watch};

use crate::protocol::{self, FrameReader};
use crate::transaction::{BoxStream, Runtime};
use crate::txn_config::{Level, civil_from_days, log};
use crate::txn_startup::Login;

const ADMIN_DATABASE: &str = "pgbouncer";
const ADMIN_USER: &str = "pgbouncer";
const DEFAULT_SQLSTATE: &str = "08P01";
const SHUTTING_DOWN: &str = "server shutting down";

/// Commands that upstream PgBouncer accepts but this runtime does not implement.
/// They fail with an explicit error instead of a fake result.
const UNSUPPORTED_COMMANDS: &[&str] = &[
    "disable",
    "enable",
    "kill",
    "kill_client",
    "select",
    "wait_close",
];

/// Parameters sent to an admin console client after login, as upstream does.
const ADMIN_PARAMETERS: &[(&str, &str)] = &[
    (
        "server_version",
        concat!(env!("CARGO_PKG_VERSION"), "/bouncer"),
    ),
    ("client_encoding", "UTF8"),
    ("server_encoding", "UTF8"),
    ("DateStyle", "ISO"),
    ("TimeZone", "GMT"),
    ("standard_conforming_strings", "on"),
    ("is_superuser", "on"),
];

/// Checks a SET value and returns its normalized form, or the reason it was refused.
type SettingCheck = fn(&str) -> Result<String, String>;

/// Settings that SET may change. Each entry validates and normalizes a value.
/// Values are stored in `TxnConfig.options` under the key.
const SETTINGS: &[(&str, SettingCheck)] = &[
    ("pool_mode", check_pool_mode),
    ("default_pool_size", check_positive),
    ("max_prepared_statements", check_count),
    ("query_wait_timeout", check_count),
    ("query_timeout", check_count),
    ("transaction_timeout", check_count),
    ("idle_transaction_timeout", check_count),
    ("server_lifetime", check_count),
    ("auth_type", check_auth_type),
    ("client_tls_sslmode", check_client_tls_sslmode),
    ("server_tls_sslmode", check_server_tls_sslmode),
    ("ignore_startup_parameters", check_text),
    ("verbose", check_count),
];

const VERSION_COLUMNS: &[(&str, Kind)] = &[("version", Kind::Text)];

const SOCKET_COLUMNS: &[(&str, Kind)] = &[
    ("type", Kind::Text),
    ("user", Kind::Text),
    ("database", Kind::Text),
    ("replication", Kind::Text),
    ("state", Kind::Text),
    ("addr", Kind::Text),
    ("port", Kind::Int4),
    ("local_addr", Kind::Text),
    ("local_port", Kind::Int4),
    ("connect_time", Kind::Text),
    ("request_time", Kind::Text),
    ("wait", Kind::Int4),
    ("wait_us", Kind::Int4),
    ("close_needed", Kind::Int4),
    ("ptr", Kind::Text),
    ("link", Kind::Text),
    ("remote_pid", Kind::Int4),
    ("tls", Kind::Text),
    ("application_name", Kind::Text),
    ("prepared_statements", Kind::Int4),
    ("id", Kind::Int4),
];

const STATS_COLUMNS: &[(&str, Kind)] = &[
    ("database", Kind::Text),
    ("total_server_assignment_count", Kind::Int8),
    ("total_xact_count", Kind::Int8),
    ("total_query_count", Kind::Int8),
    ("total_received", Kind::Int8),
    ("total_sent", Kind::Int8),
    ("total_xact_time", Kind::Int8),
    ("total_query_time", Kind::Int8),
    ("total_wait_time", Kind::Int8),
    ("total_client_parse_count", Kind::Int8),
    ("total_server_parse_count", Kind::Int8),
    ("total_bind_count", Kind::Int8),
    ("total_client_login_count", Kind::Int8),
    ("avg_server_assignment_count", Kind::Int8),
    ("avg_xact_count", Kind::Int8),
    ("avg_query_count", Kind::Int8),
    ("avg_recv", Kind::Int8),
    ("avg_sent", Kind::Int8),
    ("avg_xact_time", Kind::Int8),
    ("avg_query_time", Kind::Int8),
    ("avg_wait_time", Kind::Int8),
    ("avg_client_parse_count", Kind::Int8),
    ("avg_server_parse_count", Kind::Int8),
    ("avg_bind_count", Kind::Int8),
    ("avg_client_login_count", Kind::Int8),
];

const STATS_TOTALS_COLUMNS: &[(&str, Kind)] = &[
    ("database", Kind::Text),
    ("server_assignment_count", Kind::Int8),
    ("xact_count", Kind::Int8),
    ("query_count", Kind::Int8),
    ("bytes_received", Kind::Int8),
    ("bytes_sent", Kind::Int8),
    ("xact_time", Kind::Int8),
    ("query_time", Kind::Int8),
    ("wait_time", Kind::Int8),
    ("client_parse_count", Kind::Int8),
    ("server_parse_count", Kind::Int8),
    ("bind_count", Kind::Int8),
    ("client_login_count", Kind::Int8),
];

/// Process-wide control state. The runtime owns one; the admin console and the
/// connection tasks share it through `Arc<Runtime>`.
#[derive(Clone)]
pub struct Control {
    shared: Arc<Shared>,
}

impl Control {
    pub fn new() -> Self {
        let (gate, _) = watch::channel(Gate::default());
        Self {
            shared: Arc::new(Shared {
                registry: Mutex::new(Registry::default()),
                gate,
                changed: Notify::new(),
                started: Instant::now(),
                client_ids: AtomicU64::new(0),
                server_ids: AtomicU64::new(0),
            }),
        }
    }

    /// Registers a logged-in client. Counts one client login for the database.
    /// Dropping the returned slot removes the client from the registry.
    pub fn register_client(&self, info: ClientInfo) -> ClientSlot {
        let id = self.shared.client_ids.fetch_add(1, Ordering::Relaxed) + 1;
        let now = SystemTime::now();
        {
            let mut registry = self.shared.registry();
            registry.stats_for(&info.database).client_logins += 1;
            registry.clients.insert(
                id,
                ClientEntry {
                    info,
                    connect_time: now,
                    request_time: now,
                    state: ClientState::Idle,
                    waiting_since: None,
                    prepared_statements: 0,
                },
            );
        }
        ClientSlot {
            id,
            shared: Arc::clone(&self.shared),
        }
    }

    /// Registers a backend connection. It starts in `ServerState::Login`.
    /// Dropping the returned slot removes the server from the registry.
    pub fn register_server(&self, info: ServerInfo) -> ServerSlot {
        let id = self.shared.server_ids.fetch_add(1, Ordering::Relaxed) + 1;
        let now = SystemTime::now();
        self.shared.registry().servers.insert(
            id,
            ServerEntry {
                info,
                connect_time: now,
                request_time: now,
                state: ServerState::Login,
                prepared_statements: 0,
            },
        );
        ServerSlot {
            id,
            shared: Arc::clone(&self.shared),
        }
    }

    /// Records a server assignment and the time the client waited for it.
    pub fn record_assignment(&self, database: &str, waited: Duration) {
        let mut registry = self.shared.registry();
        let stats = registry.stats_for(database);
        stats.server_assignments += 1;
        stats.wait_micros += micros(waited);
    }

    /// Records one completed transaction.
    pub fn record_transaction(&self, database: &str, duration: Duration) {
        let mut registry = self.shared.registry();
        let stats = registry.stats_for(database);
        stats.transactions += 1;
        stats.transaction_micros += micros(duration);
    }

    /// Records one query. Use this for each simple or extended-protocol execution.
    pub fn record_query(&self, database: &str, duration: Duration) {
        let mut registry = self.shared.registry();
        let stats = registry.stats_for(database);
        stats.queries += 1;
        stats.query_micros += micros(duration);
    }

    /// Records bytes received from clients.
    pub fn record_client_bytes(&self, database: &str, bytes: u64) {
        self.shared.registry().stats_for(database).client_bytes += bytes;
    }

    /// Records bytes sent to servers.
    pub fn record_server_bytes(&self, database: &str, bytes: u64) {
        self.shared.registry().stats_for(database).server_bytes += bytes;
    }

    /// Records one prepared-statement event: a client Parse, a server Parse, or a Bind.
    pub fn record_prepared(&self, database: &str, event: PreparedEvent) {
        let mut registry = self.shared.registry();
        let stats = registry.stats_for(database);
        match event {
            PreparedEvent::ClientParse => stats.client_parses += 1,
            PreparedEvent::ServerParse => stats.server_parses += 1,
            PreparedEvent::Bind => stats.binds += 1,
        }
    }

    /// Waits while the database is paused. Call this before each checkout.
    /// Returns an error when a shutdown refuses new work.
    pub async fn wait_gate(&self, database: &str) -> io::Result<()> {
        let mut gate = self.shared.gate.subscribe();
        loop {
            let (refused, paused) = {
                let state = gate.borrow_and_update();
                (state.refuses_work(), state.is_paused(database))
            };
            if refused {
                return Err(shutdown_error());
            }
            if !paused {
                return Ok(());
            }
            gate.changed().await.map_err(|_| shutdown_error())?;
        }
    }

    /// The current shutdown mode. Accept new logins only when this is `None`.
    pub fn shutdown_mode(&self) -> ShutdownMode {
        self.gate().shutdown
    }

    /// Resolves when a SHUTDOWN command has been issued.
    pub async fn shutdown_requested(&self) -> ShutdownMode {
        let mut gate = self.shared.gate.subscribe();
        loop {
            let mode = gate.borrow_and_update().shutdown;
            if mode != ShutdownMode::None {
                return mode;
            }
            if gate.changed().await.is_err() {
                return ShutdownMode::None;
            }
        }
    }

    /// Resolves when the process may exit. `WaitForServers` waits for no active
    /// servers. `WaitForClients` waits for no registered clients. `Immediate`
    /// resolves at once.
    pub async fn shutdown_complete(&self) -> ShutdownMode {
        let mode = self.shutdown_requested().await;
        loop {
            let notified = self.shared.changed.notified();
            if self.drained(mode) {
                return mode;
            }
            notified.await;
        }
    }

    /// Sets the shutdown mode. The admin console calls this for SHUTDOWN.
    pub fn begin_shutdown(&self, mode: ShutdownMode) {
        self.modify_gate(|gate| gate.shutdown = mode);
    }

    fn drained(&self, mode: ShutdownMode) -> bool {
        let registry = self.shared.registry();
        match mode {
            ShutdownMode::None => false,
            ShutdownMode::Immediate => true,
            ShutdownMode::WaitForServers => !registry
                .servers
                .values()
                .any(|server| server.state == ServerState::Active),
            ShutdownMode::WaitForClients => registry.clients.is_empty(),
        }
    }

    fn gate(&self) -> Gate {
        self.shared.gate.borrow().clone()
    }

    /// Changes the gate and returns the closure's result. The change and the
    /// result are atomic with respect to other gate changes.
    fn modify_gate<R>(&self, change: impl FnOnce(&mut Gate) -> R) -> R {
        let mut result = None;
        self.shared
            .gate
            .send_modify(|gate| result = Some(change(gate)));
        result.expect("send_modify always runs its closure")
    }

    /// Waits until no server is active. `None` covers every database.
    async fn wait_servers_idle(&self, database: Option<&str>) {
        loop {
            let notified = self.shared.changed.notified();
            let busy = self.shared.registry().servers.values().any(|server| {
                server.state == ServerState::Active
                    && database.is_none_or(|name| server.info.database == name)
            });
            if !busy {
                return;
            }
            notified.await;
        }
    }

    fn client_table(&self) -> Table {
        let registry = self.shared.registry();
        let now = Instant::now();
        let mut table = Table::new(SOCKET_COLUMNS);
        for (id, client) in &registry.clients {
            let waited = client
                .waiting_since
                .map(|since| now.saturating_duration_since(since))
                .unwrap_or_default();
            table.push(vec![
                "C".to_owned(),
                client.info.user.clone(),
                client.info.database.clone(),
                "none".to_owned(),
                client.state.label().to_owned(),
                client.info.remote_addr.clone(),
                client.info.remote_port.to_string(),
                client.info.local_addr.clone(),
                client.info.local_port.to_string(),
                format_timestamp(client.connect_time),
                format_timestamp(client.request_time),
                waited.as_secs().to_string(),
                waited.subsec_micros().to_string(),
                "0".to_owned(),
                String::new(),
                String::new(),
                "0".to_owned(),
                String::new(),
                client.info.application_name.clone(),
                client.prepared_statements.to_string(),
                id.to_string(),
            ]);
        }
        table
    }

    fn server_table(&self) -> Table {
        let registry = self.shared.registry();
        let mut table = Table::new(SOCKET_COLUMNS);
        for (id, server) in &registry.servers {
            table.push(vec![
                "S".to_owned(),
                server.info.user.clone(),
                server.info.database.clone(),
                "none".to_owned(),
                server.state.label().to_owned(),
                server.info.remote_addr.clone(),
                server.info.remote_port.to_string(),
                server.info.local_addr.clone(),
                server.info.local_port.to_string(),
                format_timestamp(server.connect_time),
                format_timestamp(server.request_time),
                "0".to_owned(),
                "0".to_owned(),
                "0".to_owned(),
                String::new(),
                String::new(),
                "0".to_owned(),
                String::new(),
                String::new(),
                server.prepared_statements.to_string(),
                id.to_string(),
            ]);
        }
        table
    }

    fn stats_table(&self) -> Table {
        let registry = self.shared.registry();
        let elapsed = micros(self.shared.started.elapsed());
        let rate = |count: u64| per_second(count, elapsed).to_string();
        let mean = |total: u64, count: u64| {
            if count == 0 {
                "0".to_owned()
            } else {
                (total / count).to_string()
            }
        };
        let mut table = Table::new(STATS_COLUMNS);
        for (database, stats) in &registry.stats {
            table.push(vec![
                database.clone(),
                stats.server_assignments.to_string(),
                stats.transactions.to_string(),
                stats.queries.to_string(),
                stats.client_bytes.to_string(),
                stats.server_bytes.to_string(),
                stats.transaction_micros.to_string(),
                stats.query_micros.to_string(),
                stats.wait_micros.to_string(),
                stats.client_parses.to_string(),
                stats.server_parses.to_string(),
                stats.binds.to_string(),
                stats.client_logins.to_string(),
                rate(stats.server_assignments),
                rate(stats.transactions),
                rate(stats.queries),
                rate(stats.client_bytes),
                rate(stats.server_bytes),
                mean(stats.transaction_micros, stats.transactions),
                mean(stats.query_micros, stats.queries),
                mean(stats.wait_micros, stats.server_assignments),
                rate(stats.client_parses),
                rate(stats.server_parses),
                rate(stats.binds),
                rate(stats.client_logins),
            ]);
        }
        table
    }

    fn stats_totals_table(&self) -> Table {
        let registry = self.shared.registry();
        let mut table = Table::new(STATS_TOTALS_COLUMNS);
        for (database, stats) in &registry.stats {
            table.push(vec![
                database.clone(),
                stats.server_assignments.to_string(),
                stats.transactions.to_string(),
                stats.queries.to_string(),
                stats.client_bytes.to_string(),
                stats.server_bytes.to_string(),
                stats.transaction_micros.to_string(),
                stats.query_micros.to_string(),
                stats.wait_micros.to_string(),
                stats.client_parses.to_string(),
                stats.server_parses.to_string(),
                stats.binds.to_string(),
                stats.client_logins.to_string(),
            ]);
        }
        table
    }
}

impl Default for Control {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Control {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Control").finish_non_exhaustive()
    }
}

/// A registered client connection. Dropping it removes the client.
pub struct ClientSlot {
    id: u64,
    shared: Arc<Shared>,
}

impl ClientSlot {
    #[cfg(test)]
    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn set_state(&self, state: ClientState) {
        if let Some(client) = self.shared.registry().clients.get_mut(&self.id) {
            client.set_state(state);
        }
    }

    pub fn set_prepared_statements(&self, count: usize) {
        if let Some(client) = self.shared.registry().clients.get_mut(&self.id) {
            client.prepared_statements = count;
        }
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.shared.registry().clients.remove(&self.id);
        self.shared.changed.notify_waiters();
    }
}

/// A registered backend connection. Dropping it removes the server.
pub struct ServerSlot {
    id: u64,
    shared: Arc<Shared>,
}

impl ServerSlot {
    pub fn set_state(&self, state: ServerState) {
        if let Some(server) = self.shared.registry().servers.get_mut(&self.id) {
            server.state = state;
            server.request_time = SystemTime::now();
        }
        self.shared.changed.notify_waiters();
    }

    pub fn set_prepared_statements(&self, count: usize) {
        if let Some(server) = self.shared.registry().servers.get_mut(&self.id) {
            server.prepared_statements = count;
        }
    }
}

impl Drop for ServerSlot {
    fn drop(&mut self) {
        self.shared.registry().servers.remove(&self.id);
        self.shared.changed.notify_waiters();
    }
}

#[derive(Clone, Debug)]
pub struct ClientInfo {
    pub user: String,
    pub database: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub local_addr: String,
    pub local_port: u16,
    pub application_name: String,
}

#[derive(Clone, Debug)]
pub struct ServerInfo {
    pub user: String,
    pub database: String,
    pub remote_addr: String,
    pub remote_port: u16,
    pub local_addr: String,
    pub local_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientState {
    /// Logged in with no server assigned.
    Idle,
    /// Waiting for a server, usually because the database is paused or the pool is full.
    Waiting,
    /// Holding a server, for a query or an open transaction.
    Active,
}

impl ClientState {
    fn label(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Waiting => "waiting",
            Self::Active => "active",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServerState {
    /// Connecting and authenticating to PostgreSQL.
    Login,
    /// Connected and not assigned to a client.
    Idle,
    /// Assigned to a client.
    Active,
}

impl ServerState {
    fn label(self) -> &'static str {
        // Upstream PgBouncer calls a server that is still logging in "new".
        match self {
            Self::Login => "new",
            Self::Idle => "idle",
            Self::Active => "active",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreparedEvent {
    ClientParse,
    ServerParse,
    Bind,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ShutdownMode {
    #[default]
    None,
    WaitForClients,
    WaitForServers,
    Immediate,
}

struct Shared {
    registry: Mutex<Registry>,
    gate: watch::Sender<Gate>,
    changed: Notify,
    started: Instant,
    client_ids: AtomicU64,
    server_ids: AtomicU64,
}

impl Shared {
    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
struct Registry {
    clients: BTreeMap<u64, ClientEntry>,
    servers: BTreeMap<u64, ServerEntry>,
    stats: BTreeMap<String, Totals>,
}

impl Registry {
    fn stats_for(&mut self, database: &str) -> &mut Totals {
        self.stats.entry(database.to_owned()).or_default()
    }
}

struct ClientEntry {
    info: ClientInfo,
    connect_time: SystemTime,
    request_time: SystemTime,
    state: ClientState,
    waiting_since: Option<Instant>,
    prepared_statements: usize,
}

impl ClientEntry {
    fn set_state(&mut self, state: ClientState) {
        self.state = state;
        self.waiting_since = (state == ClientState::Waiting).then(Instant::now);
        if state != ClientState::Idle {
            self.request_time = SystemTime::now();
        }
    }
}

struct ServerEntry {
    info: ServerInfo,
    connect_time: SystemTime,
    request_time: SystemTime,
    state: ServerState,
    prepared_statements: usize,
}

/// Counters for one database. Field names follow the upstream SHOW columns.
#[derive(Clone, Copy, Debug, Default)]
struct Totals {
    server_assignments: u64,
    transactions: u64,
    transaction_micros: u64,
    queries: u64,
    query_micros: u64,
    client_bytes: u64,
    server_bytes: u64,
    wait_micros: u64,
    client_parses: u64,
    server_parses: u64,
    binds: u64,
    client_logins: u64,
}

#[derive(Clone, Debug, Default)]
struct Gate {
    paused_all: bool,
    paused: BTreeSet<String>,
    shutdown: ShutdownMode,
}

impl Gate {
    fn is_paused(&self, database: &str) -> bool {
        self.paused_all || self.paused.contains(database)
    }

    fn refuses_work(&self) -> bool {
        matches!(
            self.shutdown,
            ShutdownMode::WaitForServers | ShutdownMode::Immediate
        )
    }
}

#[derive(Debug)]
struct ShutdownError;

impl fmt::Display for ShutdownError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(SHUTTING_DOWN)
    }
}

impl std::error::Error for ShutdownError {}

pub(crate) fn shutdown_error() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, ShutdownError)
}

pub(crate) fn is_shutdown_error(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|source| source.downcast_ref::<ShutdownError>())
        .is_some()
}

fn micros(duration: Duration) -> u64 {
    u64::try_from(duration.as_micros()).unwrap_or(u64::MAX)
}

/// Events per second over the runtime's lifetime, as upstream calc_average does.
fn per_second(count: u64, elapsed_micros: u64) -> u64 {
    if elapsed_micros == 0 {
        return 0;
    }
    (u128::from(count) * 1_000_000 / u128::from(elapsed_micros)) as u64
}

/// Formats a time as `YYYY-MM-DD HH:MM:SS` in UTC.
fn format_timestamp(time: SystemTime) -> String {
    let seconds = time
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64);
    let days = seconds.div_euclid(86_400);
    let second_of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);

    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        second_of_day / 3_600,
        second_of_day % 3_600 / 60,
        second_of_day % 60
    )
}

unsafe extern "C" {
    safe fn getuid() -> u32;
}

/// Serves the admin console on the `pgbouncer` database.
///
/// Call this after authentication has succeeded. This function sends
/// AuthenticationOk, the parameter status rows, and ReadyForQuery. Then it answers
/// simple queries until the client sends Terminate or disconnects.
pub async fn serve_admin(
    socket: BoxStream,
    rt: Arc<Runtime>,
    login: Login,
    local_peer: Option<u32>,
) -> io::Result<()> {
    let (reader, mut writer) = split(socket);
    let mut reader = FrameReader::new(reader);

    if !is_admin(&rt, &login, local_peer) {
        writer
            .write_all(&protocol::error_response(
                "28000",
                &format!(
                    "user \"{}\" is not allowed to use the admin console",
                    login.user
                ),
            ))
            .await?;
        writer.flush().await?;
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "admin console access denied",
        ));
    }

    // authenticate() does not send AuthenticationOk. On the normal path the backend
    // welcome supplies it, but the admin console has no backend, so it sends it here.
    let mut welcome = authentication_ok().to_vec();
    for (name, value) in ADMIN_PARAMETERS {
        welcome.extend_from_slice(&parameter_status(name, value));
    }
    welcome.extend_from_slice(&ready_for_query());
    writer.write_all(&welcome).await?;
    writer.flush().await?;

    // Admin clients are listed like any other client. The row shows "idle"
    // because no server is ever assigned to them.
    let _admin = rt.control.register_client(ClientInfo {
        user: login.user.clone(),
        database: login.database.clone(),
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

    while let Some(frame) = reader.read_frame().await? {
        match protocol::frame_kind(&frame) {
            b'Q' => {
                let query = query_text(protocol::frame_body(&frame))?;
                let reply = match parse_command(query) {
                    Ok(command) => run_command(&rt, command).await,
                    Err(error) => Err(error),
                };
                let mut bytes = match reply {
                    Ok(bytes) => bytes,
                    Err(error) => error.frame().to_vec(),
                };
                bytes.extend_from_slice(&ready_for_query());
                writer.write_all(&bytes).await?;
                writer.flush().await?;
            }
            b'X' => break,
            b'P' | b'B' | b'E' => {
                // Upstream reports the error, then disconnects.
                let error =
                    CommandError::new("extended query protocol not supported by admin console");
                writer.write_all(&error.frame()).await?;
                writer.write_all(&ready_for_query()).await?;
                writer.flush().await?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "extended query protocol used on admin console",
                ));
            }
            kind => {
                let error = CommandError::new(format!(
                    "unsupported packet type for admin console: {}",
                    kind as char
                ));
                writer.write_all(&error.frame()).await?;
                writer.write_all(&ready_for_query()).await?;
                writer.flush().await?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported packet on admin console",
                ));
            }
        }
    }
    Ok(())
}

/// Admin rights follow upstream. The Unix peer must match this process's UID and
/// log in as `pgbouncer`, or the user must be listed in `admin_users`.
fn is_admin(rt: &Runtime, login: &Login, local_peer: Option<u32>) -> bool {
    if local_peer == Some(getuid()) && login.user == ADMIN_USER {
        return true;
    }
    let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
    config
        .options
        .get("admin_users")
        .is_some_and(|users| users.split(',').any(|user| user.trim() == login.user))
}

fn query_text(body: &[u8]) -> io::Result<&str> {
    let end = body
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(body.len());
    std::str::from_utf8(&body[..end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "admin query is not UTF-8"))
}

async fn run_command(rt: &Runtime, command: Command) -> Result<Vec<u8>, CommandError> {
    match command {
        Command::Show(item) => show(rt, &item),
        Command::Set { key, value } => {
            set_setting(rt, &key, &value)?;
            Ok(command_complete("SET")?)
        }
        Command::Pause(database) => {
            match database.as_deref() {
                Some(database) => log(Level::Log, format!("PAUSE '{database}' command issued")),
                None => log(Level::Log, "PAUSE command issued"),
            }
            pause(rt, database.as_deref()).await?;
            Ok(command_complete("PAUSE")?)
        }
        Command::Resume(database) => {
            match database.as_deref() {
                Some(database) => log(Level::Log, format!("RESUME '{database}' command issued")),
                None => log(Level::Log, "RESUME command issued"),
            }
            resume(rt, database.as_deref())?;
            Ok(command_complete("RESUME")?)
        }
        Command::Shutdown(mode) => {
            match mode {
                ShutdownMode::Immediate => log(Level::Log, "SHUTDOWN command issued"),
                ShutdownMode::WaitForClients => {
                    log(Level::Log, "SHUTDOWN WAIT_FOR_CLIENTS command issued")
                }
                ShutdownMode::WaitForServers => {
                    log(Level::Log, "SHUTDOWN WAIT_FOR_SERVERS command issued")
                }
                ShutdownMode::None => unreachable!("SHUTDOWN cannot use the None mode"),
            }
            rt.control.begin_shutdown(mode);
            Ok(command_complete("SHUTDOWN")?)
        }
        Command::Reconnect(database) => {
            if let Some(database) = database.as_deref() {
                check_database(rt, "reconnect", database)?;
                log(Level::Log, format!("RECONNECT '{database}' command issued"));
            } else {
                log(Level::Log, "RECONNECT command issued");
            }
            rt.reconnect_pools(database.as_deref());
            Ok(command_complete("RECONNECT")?)
        }
        Command::Reload => {
            reload(rt)?;
            Ok(command_complete("RELOAD")?)
        }
        Command::Unsupported(name) => Err(CommandError::new(format!(
            "unsupported admin command: {name}"
        ))),
    }
}

fn show(rt: &Runtime, item: &str) -> Result<Vec<u8>, CommandError> {
    let table = match item {
        "version" => {
            let mut table = Table::new(VERSION_COLUMNS);
            table.push(vec![format!("pgbrouncer {}", env!("CARGO_PKG_VERSION"))]);
            table
        }
        "clients" => rt.control.client_table(),
        "servers" => rt.control.server_table(),
        "stats" => rt.control.stats_table(),
        "stats_totals" => rt.control.stats_totals_table(),
        _ => return Err(CommandError::new(format!("unsupported SHOW item: {item}"))),
    };
    Ok(table.encode("SHOW")?)
}

/// Validates the value, then stores it in the global options. Reconcile pools
/// after a change so later checkouts use the effective settings.
fn set_setting(rt: &Runtime, key: &str, value: &str) -> Result<(), CommandError> {
    let Some((name, check)) = SETTINGS.iter().find(|(name, _)| *name == key) else {
        return Err(CommandError::new(format!("unsupported setting: {key}")));
    };
    let value = check(value).map_err(CommandError::new)?;
    rt.config
        .write()
        .unwrap_or_else(PoisonError::into_inner)
        .options
        .insert((*name).to_owned(), value);
    rt.reconcile_pools();
    Ok(())
}

async fn pause(rt: &Runtime, database: Option<&str>) -> Result<(), CommandError> {
    match database {
        None => {
            let was_paused = rt
                .control
                .modify_gate(|gate| std::mem::replace(&mut gate.paused_all, true));
            if was_paused {
                return Err(CommandError::new("already paused"));
            }
            rt.control.wait_servers_idle(None).await;
        }
        Some(database) => {
            check_database(rt, "pause", database)?;
            rt.control
                .modify_gate(|gate| gate.paused.insert(database.to_owned()));
            rt.control.wait_servers_idle(Some(database)).await;
        }
    }
    Ok(())
}

fn resume(rt: &Runtime, database: Option<&str>) -> Result<(), CommandError> {
    match database {
        None => rt.control.modify_gate(|gate| {
            if gate.shutdown != ShutdownMode::None {
                return Err(CommandError::new("pooler is shutting down"));
            }
            if !gate.paused_all {
                return Err(CommandError::new("pooler is not paused"));
            }
            gate.paused_all = false;
            Ok(())
        }),
        Some(database) => {
            check_database(rt, "resume", database)?;
            rt.control.modify_gate(|gate| {
                if gate.paused.remove(database) {
                    Ok(())
                } else {
                    Err(CommandError::new(format!(
                        "database {database} is not paused"
                    )))
                }
            })
        }
    }
}

/// Re-reads the config file and replaces the runtime config. SET values are
/// discarded, as they are in upstream PgBouncer.
fn reload(rt: &Runtime) -> Result<(), CommandError> {
    log(Level::Log, "RELOAD command issued");
    rt.reload_config().map_err(|error| {
        log(Level::Error, format!("RELOAD failed: {error}"));
        CommandError::with_sqlstate("F0000", "RELOAD failed, see logs for additional details")
    })
}

/// Accepts only databases named in the config, and never the admin database.
fn check_database(rt: &Runtime, verb: &str, database: &str) -> Result<(), CommandError> {
    if database == ADMIN_DATABASE {
        return Err(CommandError::new(format!(
            "cannot {verb} admin db: {database}"
        )));
    }
    let known = rt
        .config
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .databases
        .contains_key(database);
    if known {
        Ok(())
    } else {
        Err(CommandError::new(format!("no such database: {database}")))
    }
}

fn check_pool_mode(value: &str) -> Result<String, String> {
    if value.eq_ignore_ascii_case("transaction") {
        Ok("transaction".to_owned())
    } else {
        Err(format!("pool_mode must be transaction, not {value}"))
    }
}

fn check_count(value: &str) -> Result<String, String> {
    value
        .parse::<u32>()
        .map(|count| count.to_string())
        .map_err(|_| format!("{value} is not a non-negative integer"))
}

fn check_positive(value: &str) -> Result<String, String> {
    match check_count(value)?.as_str() {
        "0" => Err("value must be positive".to_owned()),
        count => Ok(count.to_owned()),
    }
}

fn check_text(value: &str) -> Result<String, String> {
    if value.contains('\0') {
        Err("value cannot contain NUL bytes".to_owned())
    } else {
        Ok(value.to_owned())
    }
}

fn check_auth_type(value: &str) -> Result<String, String> {
    if ["trust", "plain", "md5", "scram-sha-256"]
        .iter()
        .any(|supported| value.eq_ignore_ascii_case(supported))
    {
        Ok(value.to_ascii_lowercase())
    } else {
        Err(format!(
            "auth_type {value} is not supported by transaction pooling"
        ))
    }
}

fn check_client_tls_sslmode(value: &str) -> Result<String, String> {
    crate::txn_config::validate_tls_sslmode("client_tls_sslmode", value)
}

fn check_server_tls_sslmode(value: &str) -> Result<String, String> {
    crate::txn_config::validate_tls_sslmode("server_tls_sslmode", value)
}

#[derive(Debug, Eq, PartialEq)]
enum Command {
    Show(String),
    Set { key: String, value: String },
    Pause(Option<String>),
    Resume(Option<String>),
    Shutdown(ShutdownMode),
    Reconnect(Option<String>),
    Reload,
    Unsupported(String),
}

#[derive(Debug, Eq, PartialEq)]
enum Token {
    Word(String),
    Identifier(String),
    Text(String),
    Equals,
}

impl Token {
    /// The word, identifier, or string value. `=` has no value.
    fn value(&self) -> Option<&str> {
        match self {
            Self::Word(value) | Self::Identifier(value) | Self::Text(value) => Some(value.as_str()),
            Self::Equals => None,
        }
    }
}

/// Splits an admin query into words, quoted identifiers, quoted strings, and `=`.
/// A single trailing `;` is allowed. Anything else returns `None`.
fn tokenize(input: &str) -> Option<Vec<Token>> {
    let mut tokens = Vec::new();
    let mut chars = input.chars().peekable();
    while let Some(&character) = chars.peek() {
        match character {
            _ if character.is_ascii_whitespace() => {
                chars.next();
            }
            '=' => {
                chars.next();
                tokens.push(Token::Equals);
            }
            ';' => {
                chars.next();
                if chars.any(|rest| !rest.is_ascii_whitespace()) {
                    return None;
                }
                break;
            }
            '"' | '\'' => {
                chars.next();
                let mut text = String::new();
                loop {
                    match chars.next()? {
                        quote if quote == character => {
                            if chars.peek() == Some(&character) {
                                chars.next();
                                text.push(quote);
                            } else {
                                break;
                            }
                        }
                        other => text.push(other),
                    }
                }
                tokens.push(if character == '"' {
                    Token::Identifier(text)
                } else {
                    Token::Text(text)
                });
            }
            _ if character.is_ascii_alphanumeric() || character == '_' => {
                let mut word = String::new();
                while let Some(&next) = chars.peek() {
                    if !(next.is_ascii_alphanumeric() || next == '_') {
                        break;
                    }
                    word.push(next);
                    chars.next();
                }
                tokens.push(Token::Word(word));
            }
            _ => return None,
        }
    }
    Some(tokens)
}

fn parse_command(query: &str) -> Result<Command, CommandError> {
    let invalid = || CommandError::new(format!("invalid command '{query}'"));
    let tokens = tokenize(query).ok_or_else(invalid)?;
    let Some((Token::Word(name), args)) = tokens.split_first() else {
        return Err(invalid());
    };
    let name = name.to_ascii_lowercase();

    let command = match (name.as_str(), args) {
        ("set", [key, separator, value]) => {
            let to_keyword =
                matches!(separator, Token::Word(word) if word.eq_ignore_ascii_case("to"));
            if !(matches!(separator, Token::Equals) || to_keyword) {
                return Err(invalid());
            }
            let (Some(key), Some(value)) = (key.value(), value.value()) else {
                return Err(invalid());
            };
            Command::Set {
                key: key.to_ascii_lowercase(),
                value: value.to_owned(),
            }
        }
        ("show", [item]) => Command::Show(item.value().ok_or_else(invalid)?.to_ascii_lowercase()),
        ("pause", []) => Command::Pause(None),
        ("pause", [database]) => {
            Command::Pause(Some(database.value().ok_or_else(invalid)?.to_owned()))
        }
        ("resume", []) => Command::Resume(None),
        ("resume", [database]) => {
            Command::Resume(Some(database.value().ok_or_else(invalid)?.to_owned()))
        }
        ("shutdown", []) => Command::Shutdown(ShutdownMode::Immediate),
        ("shutdown", [mode]) => {
            let mode = match mode
                .value()
                .ok_or_else(invalid)?
                .to_ascii_uppercase()
                .as_str()
            {
                "WAIT_FOR_CLIENTS" => ShutdownMode::WaitForClients,
                "WAIT_FOR_SERVERS" => ShutdownMode::WaitForServers,
                _ => return Err(invalid()),
            };
            Command::Shutdown(mode)
        }
        ("reconnect", []) => Command::Reconnect(None),
        ("reconnect", [database]) => {
            Command::Reconnect(Some(database.value().ok_or_else(invalid)?.to_owned()))
        }
        ("reload", []) => Command::Reload,
        (name, _) if UNSUPPORTED_COMMANDS.contains(&name) => Command::Unsupported(name.to_owned()),
        _ => return Err(invalid()),
    };
    Ok(command)
}

#[derive(Debug)]
struct CommandError {
    sqlstate: &'static str,
    message: String,
}

impl CommandError {
    fn new(message: impl Into<String>) -> Self {
        Self::with_sqlstate(DEFAULT_SQLSTATE, message)
    }

    fn with_sqlstate(sqlstate: &'static str, message: impl Into<String>) -> Self {
        Self {
            sqlstate,
            message: message.into(),
        }
    }

    fn frame(&self) -> Bytes {
        protocol::error_response(self.sqlstate, &self.message)
    }
}

impl From<io::Error> for CommandError {
    fn from(error: io::Error) -> Self {
        Self::new(error.to_string())
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Int4,
    Int8,
}

impl Kind {
    fn oid(self) -> u32 {
        match self {
            Self::Text => 25,
            Self::Int4 => 23,
            Self::Int8 => 20,
        }
    }

    fn size(self) -> i16 {
        match self {
            Self::Text => -1,
            Self::Int4 => 4,
            Self::Int8 => 8,
        }
    }
}

/// A result set built from live values. Numeric columns use integer type OIDs,
/// so clients receive integers.
struct Table {
    columns: &'static [(&'static str, Kind)],
    rows: Vec<Vec<String>>,
}

impl Table {
    fn new(columns: &'static [(&'static str, Kind)]) -> Self {
        Self {
            columns,
            rows: Vec::new(),
        }
    }

    fn push(&mut self, row: Vec<String>) {
        debug_assert_eq!(row.len(), self.columns.len());
        self.rows.push(row);
    }

    fn encode(&self, tag: &str) -> io::Result<Vec<u8>> {
        let mut description = Vec::new();
        description.extend_from_slice(&(self.columns.len() as u16).to_be_bytes());
        for (name, kind) in self.columns {
            description.extend_from_slice(name.as_bytes());
            description.push(0);
            description.extend_from_slice(&0u32.to_be_bytes()); // table OID
            description.extend_from_slice(&0u16.to_be_bytes()); // column number
            description.extend_from_slice(&kind.oid().to_be_bytes());
            description.extend_from_slice(&kind.size().to_be_bytes());
            description.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
            description.extend_from_slice(&0u16.to_be_bytes()); // text format
        }
        let mut out = protocol::frame(b'T', &description)?.to_vec();

        for row in &self.rows {
            let mut body = Vec::new();
            body.extend_from_slice(&(row.len() as u16).to_be_bytes());
            for value in row {
                body.extend_from_slice(&(value.len() as i32).to_be_bytes());
                body.extend_from_slice(value.as_bytes());
            }
            out.extend_from_slice(&protocol::frame(b'D', &body)?);
        }
        out.extend_from_slice(&command_complete(tag)?);
        Ok(out)
    }
}

fn command_complete(tag: &str) -> io::Result<Vec<u8>> {
    let mut body = tag.as_bytes().to_vec();
    body.push(0);
    Ok(protocol::frame(b'C', &body)?.to_vec())
}

fn authentication_ok() -> Bytes {
    protocol::frame(b'R', &0u32.to_be_bytes()).expect("AuthenticationOk is a valid frame")
}

fn parameter_status(name: &str, value: &str) -> Bytes {
    let mut body = Vec::with_capacity(name.len() + value.len() + 2);
    body.extend_from_slice(name.as_bytes());
    body.push(0);
    body.extend_from_slice(value.as_bytes());
    body.push(0);
    protocol::frame(b'S', &body).expect("short ParameterStatus is a valid frame")
}

fn ready_for_query() -> Bytes {
    protocol::frame(b'Z', b"I").expect("ReadyForQuery is a valid frame")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;

    fn client_info(database: &str) -> ClientInfo {
        ClientInfo {
            user: "alice".to_owned(),
            database: database.to_owned(),
            remote_addr: "127.0.0.1".to_owned(),
            remote_port: 5000,
            local_addr: "127.0.0.1".to_owned(),
            local_port: 6432,
            application_name: String::new(),
        }
    }

    fn server_info(database: &str) -> ServerInfo {
        ServerInfo {
            user: "bouncer".to_owned(),
            database: database.to_owned(),
            remote_addr: "127.0.0.1".to_owned(),
            remote_port: 5432,
            local_addr: "127.0.0.1".to_owned(),
            local_port: 40000,
        }
    }

    #[test]
    fn parses_upstream_admin_commands() {
        assert_eq!(
            parse_command("set pool_mode = 'transaction'").unwrap(),
            Command::Set {
                key: "pool_mode".to_owned(),
                value: "transaction".to_owned(),
            }
        );
        assert_eq!(
            parse_command("SET default_pool_size TO 3;").unwrap(),
            Command::Set {
                key: "default_pool_size".to_owned(),
                value: "3".to_owned(),
            }
        );
        assert_eq!(
            parse_command("PAUSE p3x").unwrap(),
            Command::Pause(Some("p3x".to_owned()))
        );
        assert_eq!(
            parse_command("pause \"my db\"").unwrap(),
            Command::Pause(Some("my db".to_owned()))
        );
        assert_eq!(parse_command("RESUME").unwrap(), Command::Resume(None));
        assert_eq!(
            parse_command("SHUTDOWN WAIT_FOR_SERVERS").unwrap(),
            Command::Shutdown(ShutdownMode::WaitForServers)
        );
        assert_eq!(
            parse_command("shutdown").unwrap(),
            Command::Shutdown(ShutdownMode::Immediate)
        );
        assert_eq!(parse_command("reload").unwrap(), Command::Reload);
        assert_eq!(
            parse_command("show STATS_TOTALS").unwrap(),
            Command::Show("stats_totals".to_owned())
        );
        assert_eq!(
            parse_command("KILL p0").unwrap(),
            Command::Unsupported("kill".to_owned())
        );
    }

    #[test]
    fn rejects_malformed_admin_commands() {
        for query in [
            "",
            "SHOW",
            "SET x",
            "SHOW STATS extra",
            "PAUSE a b",
            "SHUTDOWN NOW",
            "SHOW STATS; SHOW",
        ] {
            assert!(parse_command(query).is_err(), "accepted {query:?}");
        }
    }

    #[test]
    fn setting_values_are_validated() {
        assert_eq!(check_pool_mode("Transaction").unwrap(), "transaction");
        assert!(check_pool_mode("session").is_err());
        assert_eq!(check_count("0").unwrap(), "0");
        assert!(check_count("-1").is_err());
        assert!(check_positive("0").is_err());
        assert_eq!(check_positive("5").unwrap(), "5");
    }

    #[test]
    fn timestamps_are_utc() {
        assert_eq!(format_timestamp(UNIX_EPOCH), "1970-01-01 00:00:00");
        assert_eq!(
            format_timestamp(UNIX_EPOCH + Duration::from_secs(1_000_000_000)),
            "2001-09-09 01:46:40"
        );
    }

    #[test]
    fn stats_totals_track_recorded_events() {
        let control = Control::new();
        let _client = control.register_client(client_info("p3x"));
        control.record_assignment("p3x", Duration::from_micros(250));
        control.record_transaction("p3x", Duration::from_micros(100));
        control.record_query("p3x", Duration::from_micros(40));
        control.record_prepared("p3x", PreparedEvent::ClientParse);
        control.record_prepared("p3x", PreparedEvent::Bind);
        control.record_prepared("p3x", PreparedEvent::Bind);

        let registry = control.shared.registry();
        let stats = &registry.stats["p3x"];
        assert_eq!(stats.client_logins, 1);
        assert_eq!(stats.server_assignments, 1);
        assert_eq!(stats.wait_micros, 250);
        assert_eq!(stats.transactions, 1);
        assert_eq!(stats.queries, 1);
        assert_eq!(stats.client_parses, 1);
        assert_eq!(stats.server_parses, 0);
        assert_eq!(stats.binds, 2);
    }

    #[test]
    fn client_state_follows_slot_lifetime() {
        let control = Control::new();
        let client = control.register_client(client_info("p0"));
        client.set_state(ClientState::Waiting);
        assert!(
            control.shared.registry().clients[&client.id()]
                .waiting_since
                .is_some()
        );
        client.set_state(ClientState::Active);
        assert!(
            control.shared.registry().clients[&client.id()]
                .waiting_since
                .is_none()
        );
        let id = client.id();
        drop(client);
        assert!(!control.shared.registry().clients.contains_key(&id));
    }

    #[tokio::test]
    async fn paused_database_blocks_checkout_until_resumed() {
        let control = Control::new();
        control.modify_gate(|gate| gate.paused.insert("p3x".to_owned()));
        assert!(
            timeout(Duration::from_millis(50), control.wait_gate("p3x"))
                .await
                .is_err()
        );
        assert!(control.wait_gate("p0").await.is_ok());

        control.modify_gate(|gate| gate.paused.remove("p3x"));
        timeout(Duration::from_secs(1), control.wait_gate("p3x"))
            .await
            .expect("resumed database should admit checkout")
            .unwrap();
    }

    #[tokio::test]
    async fn shutdown_refuses_new_work_and_drains_servers() {
        let control = Control::new();
        let server = control.register_server(server_info("p0"));
        server.set_state(ServerState::Active);
        control.begin_shutdown(ShutdownMode::WaitForServers);

        let error = control.wait_gate("p0").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(error.to_string(), SHUTTING_DOWN);
        assert!(
            timeout(Duration::from_millis(50), control.shutdown_complete())
                .await
                .is_err()
        );

        server.set_state(ServerState::Idle);
        let mode = timeout(Duration::from_secs(1), control.shutdown_complete())
            .await
            .expect("drained shutdown should complete");
        assert_eq!(mode, ShutdownMode::WaitForServers);
    }

    #[tokio::test]
    async fn pause_waits_for_active_servers_of_that_database_only() {
        let control = Control::new();
        let busy = control.register_server(server_info("p0"));
        let other = control.register_server(server_info("p1"));
        busy.set_state(ServerState::Active);
        other.set_state(ServerState::Active);

        assert!(
            timeout(
                Duration::from_millis(50),
                control.wait_servers_idle(Some("p0"))
            )
            .await
            .is_err()
        );
        busy.set_state(ServerState::Idle);
        timeout(
            Duration::from_secs(1),
            control.wait_servers_idle(Some("p0")),
        )
        .await
        .expect("p0 has no active servers");
    }

    #[test]
    fn table_frames_carry_header_rows_and_tag() {
        let mut table = Table::new(VERSION_COLUMNS);
        table.push(vec!["pgbrouncer 1.0".to_owned()]);
        let bytes = table.encode("SHOW").unwrap();

        assert_eq!(bytes[0], b'T');
        let first_length = u32::from_be_bytes(bytes[1..5].try_into().unwrap()) as usize;
        assert_eq!(bytes[1 + first_length], b'D');
        assert!(bytes.ends_with(b"C\0\0\0\x09SHOW\0"));
    }
}
