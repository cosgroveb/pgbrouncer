use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock, Weak};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::time::{sleep_until, timeout};

use crate::protocol::{FrameReader, frame, frame_body, frame_kind};
use crate::tcp_socket_options::TcpSocketOptions;
use crate::txn_cancel::{CancelBinding, CancelKey, CancelTarget};
use crate::txn_config::duration_option;
use crate::txn_config::{self, Level, Route, TxnConfig, log};
use crate::txn_params::{Attach, Tracking, Vars, Welcome, apply_startup_param};
use crate::txn_pool::{Backend, Pool};
use crate::txn_prepared::{ClientStatements, Counts, Exchange};
use crate::txn_registry::PoolRegistry;
use crate::txn_startup::{
    Login, Startup, authenticate, client_frame, client_welcome, pooler_error, read_startup,
};
use crate::txn_state::{
    ClientAdmission, ClientInfo, ClientLimitExceeded, ClientSlot, ClientState, Control,
    PreparedEvent, ShutdownMode, is_shutdown_error, serve_admin, shutdown_error,
};

const ADMIN_DATABASE: &str = "pgbouncer";
const ATTACH_TIMEOUT: Duration = Duration::from_secs(30);
const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
const BUFFER_LIMIT: usize = 1024 * 1024;
const INBOX_LIMIT: usize = 1024;
const DEFAULT_CANCEL_WAIT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_QUERY_WAIT_NOTIFY: Duration = Duration::from_secs(5);
const DEFAULT_MAX_PREPARED_STATEMENTS: usize = 200;

/// A frontend or backend socket. Plain TCP and Unix streams both fit.
pub trait Wire: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T: AsyncRead + AsyncWrite + Send + Unpin> Wire for T {}

pub type BoxStream = Box<dyn Wire>;

pub struct Runtime {
    pub config: RwLock<TxnConfig>,
    tcp_listener: RwLock<Weak<TcpListener>>,
    pub control: Control,
    pub registry: PoolRegistry,
    max_prepared_statements: AtomicUsize,
    maintenance_started: AtomicBool,
    config_changed: watch::Sender<()>,
}

impl Runtime {
    pub fn new(config: TxnConfig) -> Arc<Self> {
        let max_prepared_statements =
            max_prepared_statements(&config.options).unwrap_or(DEFAULT_MAX_PREPARED_STATEMENTS);
        Arc::new(Self {
            config: RwLock::new(config),
            tcp_listener: RwLock::new(Weak::new()),
            control: Control::new(),
            registry: PoolRegistry::new(),
            max_prepared_statements: AtomicUsize::new(max_prepared_statements),
            maintenance_started: AtomicBool::new(false),
            config_changed: watch::channel(()).0,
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
            "scram_iterations",
            "stats_users",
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
            .or_else(|| config.databases.get("*"))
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
            auth_hba: config.auth_hba.clone(),
            server_tls: config.server_tls.clone(),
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
        let pool = self.registry.get_or_create(
            &route,
            config.is_auto_database(&login.database),
            self.control.clone(),
        )?;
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
        self.registry.reconcile(&config, &self.control);
        self.registry
            .warm_configured_min_pool_sizes(&config, &self.control);
        if let Ok(limit) = max_prepared_statements(&config.options) {
            self.max_prepared_statements.store(limit, Ordering::Relaxed);
        }
        self.config_changed.send_replace(());
    }

    /// Recompute a pending login deadline from its original start when the
    /// configuration changes, including when a disabled timer becomes active.
    async fn login_deadline(
        &self,
        started: Instant,
        policy: impl Fn(&TxnConfig) -> io::Result<Option<(Duration, &'static str)>>,
    ) -> io::Result<&'static str> {
        let mut changes = self.config_changed.subscribe();
        loop {
            let deadline = {
                let config = self.config.read().unwrap_or_else(PoisonError::into_inner);
                policy(&config)?
            };
            match deadline {
                Some((duration, reason)) => {
                    tokio::select! {
                        biased;
                        _ = changes.changed() => {},
                        _ = sleep_until((started + duration).into()) => return Ok(reason),
                    }
                }
                None => {
                    // The runtime owns the sender through this await.
                    let _ = changes.changed().await;
                }
            }
        }
    }

    /// Starts route warm-up and periodic pool/database lifecycle maintenance.
    pub fn start_maintenance(self: &Arc<Self>) {
        self.ensure_maintenance();
    }

    fn ensure_maintenance(self: &Arc<Self>) {
        if self
            .maintenance_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let config = self
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        self.registry
            .warm_configured_min_pool_sizes(&config, &self.control);
        let runtime = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(1));
            loop {
                interval.tick().await;
                let Some(runtime) = runtime.upgrade() else {
                    return;
                };
                let config = runtime
                    .config
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Err(error) = runtime.registry.maintain(&config, &runtime.control) {
                    log(Level::Error, format!("pool maintenance failed: {error}"));
                }
            }
        });
    }

    /// Reconnects the selected database pools, or every pool when no database
    /// name is supplied.
    pub fn reconnect_pools(&self, database: Option<&str>) {
        self.registry.reconnect(database);
    }

    /// Closes the checkout gate and invalidates backend generations for a
    /// database, or for every non-admin database.
    pub fn begin_pause_pools(&self, database: Option<&str>) -> Result<(), String> {
        self.control.begin_pause(database)?;
        self.registry.pause(database);
        Ok(())
    }

    /// Waits until every backend slot in the selected pools has closed.
    pub async fn wait_pause_pools(&self, database: Option<&str>) {
        self.control.wait_servers_closed(database).await;
    }

    /// Pauses checkout and waits for active and connecting backends to close.
    pub async fn pause_pools(&self, database: Option<&str>) -> Result<(), String> {
        self.begin_pause_pools(database)?;
        self.wait_pause_pools(database).await;
        Ok(())
    }

    /// Reopens checkout after a database or whole-pool pause.
    pub fn resume_pools(&self, database: Option<&str>) -> Result<(), String> {
        self.control.resume(database)?;
        self.registry.resume(database);
        Ok(())
    }

    /// Reloads configuration and reconciles existing backend pools.
    pub fn reload_config(&self) -> io::Result<()> {
        txn_config::reload_shared(&self.config)?;
        self.apply_tcp_listener_options();
        self.reconcile_pools();
        Ok(())
    }

    pub fn set_tcp_listener(&self, listener: &Arc<TcpListener>) {
        *self
            .tcp_listener
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(listener);
        self.apply_tcp_listener_options();
    }

    /// Applies the current `tcp_defer_accept` setting to an open TCP listener.
    pub fn apply_tcp_listener_options(&self) {
        let listener = self
            .tcp_listener
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .upgrade();
        let Some(listener) = listener else {
            return;
        };
        let result = {
            let config = self.config.read().unwrap_or_else(PoisonError::into_inner);
            TcpSocketOptions::from_options(&config.options)
                .and_then(|options| options.apply_listener(&listener))
        };
        if let Err(error) = result {
            txn_config::log(
                Level::Warning,
                format!("could not update TCP_DEFER_ACCEPT: {error}"),
            );
        }
    }
}

/// Serves one frontend connection in transaction mode.
pub async fn serve(
    socket: BoxStream,
    rt: Arc<Runtime>,
    local_peer: Option<u32>,
    admin_only: bool,
    accepted_at: Instant,
    peer_addr: Option<std::net::SocketAddr>,
) -> io::Result<()> {
    // PgBouncer counts an accepted socket before it reads the startup packet.
    // Keep the guard across startup parsing, authentication, and the session.
    let admission = rt.control.admit_pending_client();
    rt.ensure_maintenance();
    let mut socket = Some(socket);
    let mut phase = LoginPhase::Startup;
    let prepared = tokio::select! {
        result = prepare_connection(
            &mut socket, &mut phase, Arc::clone(&rt), local_peer,
            admin_only, peer_addr, admission,
        ) => Some(result?),
        result = rt.login_deadline(accepted_at, |config| {
            let duration = config.client_login_timeout()?;
            Ok((!duration.is_zero()).then_some((duration, "client_login_timeout")))
        }) => {
            result?;
            None
        }
    };
    let Some(prepared) = prepared else {
        let reason = match phase {
            LoginPhase::Startup | LoginPhase::Authentication => "client_login_timeout",
            LoginPhase::WaitingForWelcome | LoginPhase::BackendLogin => {
                "client_login_timeout (server down)"
            }
            // A partially written welcome frame cannot be followed by an error.
            LoginPhase::FrontendWelcome => return Ok(()),
        };
        if let Some(socket) = socket.as_mut() {
            reject_with(socket, "08P01", reason).await;
        }
        return Ok(());
    };

    match prepared {
        PreparedConnection::Session(session) => (*session).run().await,
        PreparedConnection::Cancel(binding, _admission) => {
            let _cancel_socket = socket.take();
            if let Some(binding) = binding {
                let cancel_wait_timeout = {
                    let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
                    duration_option(
                        &config.options,
                        "cancel_wait_timeout",
                        DEFAULT_CANCEL_WAIT_TIMEOUT,
                    )
                };
                match cancel_wait_timeout {
                    Ok(wait_timeout) => {
                        if let Err(error) = binding.dispatch(wait_timeout).await {
                            if error.to_string() == "cancel_wait_timeout" {
                                log(Level::Log, "closing because: cancel_wait_timeout");
                            } else {
                                log(
                                    Level::Log,
                                    format!("could not dispatch PostgreSQL cancel: {error}"),
                                );
                            }
                        }
                    }
                    Err(error) => log(
                        Level::Log,
                        format!("could not read cancel_wait_timeout: {error}"),
                    ),
                }
            }
            Ok(())
        }
        PreparedConnection::Admin(socket, login, admission) => {
            let _admission = admission;
            serve_admin(socket, rt, *login, local_peer).await
        }
        PreparedConnection::Done => Ok(()),
    }
}

enum PreparedConnection {
    Session(Box<Session>),
    Cancel(Option<Arc<CancelBinding>>, ClientAdmission),
    Admin(BoxStream, Box<Login>, ClientAdmission),
    Done,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LoginPhase {
    Startup,
    Authentication,
    WaitingForWelcome,
    BackendLogin,
    FrontendWelcome,
}

enum WelcomeWriteOutcome {
    Complete,
    Cancelled,
    Shutdown,
    Failed,
}

async fn write_frontend_welcome(
    socket: &mut BoxStream,
    frames: &[Bytes],
    client_slot: &mut ClientSlot,
    control: &Control,
) -> WelcomeWriteOutcome {
    for frame in frames {
        let mut offset = 0;
        while offset < frame.len() {
            let write = tokio::select! {
                biased;
                _ = client_slot.cancelled() => return WelcomeWriteOutcome::Cancelled,
                _ = control.shutdown_refuses_work() => None,
                result = socket.write(&frame[offset..]) => Some(result),
            };
            match write {
                None => {
                    if offset > 0 {
                        let finish = tokio::select! {
                            biased;
                            _ = client_slot.cancelled() => return WelcomeWriteOutcome::Cancelled,
                            result = timeout(
                                FRAME_WRITE_TIMEOUT,
                                socket.write_all(&frame[offset..]),
                            ) => result,
                        };
                        if !matches!(finish, Ok(Ok(()))) {
                            return WelcomeWriteOutcome::Failed;
                        }
                    }
                    return WelcomeWriteOutcome::Shutdown;
                }
                Some(Ok(0)) | Some(Err(_)) => return WelcomeWriteOutcome::Failed,
                Some(Ok(written)) => offset += written,
            }
        }
    }
    WelcomeWriteOutcome::Complete
}

struct CancelRegistration {
    control: Control,
    key: CancelKey,
    binding: Arc<CancelBinding>,
}

impl CancelRegistration {
    fn new(control: Control, key: CancelKey, binding: Arc<CancelBinding>) -> Self {
        Self {
            control,
            key,
            binding,
        }
    }
}

impl Drop for CancelRegistration {
    fn drop(&mut self) {
        self.control.unregister_cancel_key(self.key, &self.binding);
    }
}

async fn prepare_connection(
    socket_slot: &mut Option<BoxStream>,
    phase: &mut LoginPhase,
    rt: Arc<Runtime>,
    local_peer: Option<u32>,
    admin_only: bool,
    peer_addr: Option<std::net::SocketAddr>,
    mut admission: ClientAdmission,
) -> io::Result<PreparedConnection> {
    let socket = socket_slot.as_mut().expect("frontend socket is available");
    let remote_ip = peer_addr.map(|address| address.ip());
    let startup = match read_startup(socket).await {
        Ok(startup) => startup,
        Err(error) => {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
    };
    let login = match startup {
        Startup::Cancel(key) => {
            return Ok(PreparedConnection::Cancel(
                rt.control.lookup_cancel_key(key),
                admission,
            ));
        }
        Startup::Login(login) => *login,
    };
    *phase = LoginPhase::Authentication;

    if login.database == ADMIN_DATABASE {
        // The admin database bypasses the global admission limit, but its
        // accepted socket remains visible in the process-wide count.
        let admin_role = crate::txn_state::is_admin(&rt, &login, local_peer);
        let stats_user = {
            let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
            config.user_list_contains("stats_users", &login.user)
        };
        if !admin_role && stats_user {
            // Stats-only console logins reserve scoped capacity before auth so
            // concurrent password prompts cannot exceed either client cap.
            let client_limits = {
                let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
                config.client_limits(ADMIN_DATABASE, &login.user)
            };
            let (max_database_clients, max_user_clients) = match client_limits {
                Ok(limits) => limits,
                Err(error) => {
                    reject(socket, &error).await;
                    return Ok(PreparedConnection::Done);
                }
            };
            if let Err(limit) = rt.control.try_admit_scoped_client(
                &mut admission,
                ADMIN_DATABASE,
                max_database_clients,
                &login.user,
                max_user_clients,
            ) {
                let message = match limit {
                    ClientLimitExceeded::Database => {
                        "client connections exceeded (max_db_client_connections)"
                    }
                    ClientLimitExceeded::User => {
                        "client connections exceeded (max_user_client_connections)"
                    }
                };
                reject_with(socket, "53300", message).await;
                return Ok(PreparedConnection::Done);
            }
        }
        let config = rt.authentication_config(&login);
        if let Err(error) = authenticate(socket, &login, &config, local_peer, remote_ip).await {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
        if admin_role {
            rt.control
                .admit_scoped_admin_client(&mut admission, ADMIN_DATABASE, &login.user);
        }
        let frontend = socket_slot.take().expect("frontend socket is available");
        return Ok(PreparedConnection::Admin(
            frontend,
            Box::new(login),
            admission,
        ));
    }

    if admin_only || rt.control.shutdown_mode() != ShutdownMode::None {
        reject_with(socket, "57P01", "server shutting down").await;
        return Ok(PreparedConnection::Done);
    }
    let max_client_conn_result = {
        let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
        config.max_client_conn()
    };
    let max_client_conn = match max_client_conn_result {
        Ok(limit) => limit,
        Err(error) => {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
    };
    if !rt
        .control
        .try_promote_client(&mut admission, max_client_conn)
    {
        reject_with(socket, "53300", "max_client_conn limit reached").await;
        return Ok(PreparedConnection::Done);
    }

    let route = match rt.route_for_login(&login) {
        Ok(route) => route,
        Err(error) => {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
    };
    let client_limits = {
        let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
        config.client_limits(&route.name, &login.user)
    };
    let (max_database_clients, max_user_clients) = match client_limits {
        Ok(limits) => limits,
        Err(error) => {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
    };
    if let Err(limit) = rt.control.try_admit_scoped_client(
        &mut admission,
        &route.name,
        max_database_clients,
        &login.user,
        max_user_clients,
    ) {
        let message = match limit {
            ClientLimitExceeded::Database => {
                "client connections exceeded (max_db_client_connections)"
            }
            ClientLimitExceeded::User => {
                "client connections exceeded (max_user_client_connections)"
            }
        };
        reject_with(socket, "53300", message).await;
        return Ok(PreparedConnection::Done);
    }
    if rt.control.database_disabled(&route.name) {
        reject_with(
            socket,
            "3D000",
            &format!("database \"{}\" is disabled", route.name),
        )
        .await;
        return Ok(PreparedConnection::Done);
    }
    let auth_config = rt.authentication_config(&login);
    if let Err(error) = authenticate(socket, &login, &auth_config, local_peer, remote_ip).await {
        reject(socket, &error).await;
        return Ok(PreparedConnection::Done);
    }
    let (route, pool) = match rt.pool_for_login(&login) {
        Ok(route_and_pool) => route_and_pool,
        Err(error) => {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
    };
    let mut client_slot = rt.control.register_pending_client(ClientInfo {
        user: login.user.clone(),
        pool_user: route.user.clone(),
        database: route.name.clone(),
        remote_addr: peer_addr.map_or_else(String::new, |addr| addr.ip().to_string()),
        remote_port: peer_addr.map_or(0, |addr| addr.port()),
        local_addr: String::new(),
        local_port: 0,
        application_name: login
            .params
            .get("application_name")
            .cloned()
            .unwrap_or_default(),
    });
    *phase = LoginPhase::WaitingForWelcome;
    let gate_result = tokio::select! {
        biased;
        _ = client_slot.cancelled() => return Ok(PreparedConnection::Done),
        _ = rt.control.shutdown_refuses_work() => {
            reject_with(socket, "57P01", "server shutting down").await;
            return Ok(PreparedConnection::Done);
        },
        result = rt.control.wait_gate(&route.name) => result,
    };
    if let Err(error) = gate_result {
        reject(socket, &error).await;
        return Ok(PreparedConnection::Done);
    }

    let config_changes = rt.config_changed.subscribe();
    let timeout_options = {
        let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
        (
            Limits::for_login(&config, &login),
            max_prepared_statements(&route.options),
            query_wait_notify(&config.options),
        )
    };
    let (limits, max_prepared, query_wait_notify) = match timeout_options {
        (Ok(limits), Ok(max_prepared), Ok(query_wait_notify)) => {
            (limits, max_prepared, query_wait_notify)
        }
        (Err(error), _, _) | (_, Err(error), _) | (_, _, Err(error)) => {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
    };
    let mut client = match client_vars(pool.tracking(), &login) {
        Ok(client) => client,
        Err(error) => {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
    };

    let login = Arc::new(login);
    let welcome = match pool.welcome() {
        Some(welcome) => {
            *phase = LoginPhase::FrontendWelcome;
            welcome
        }
        None => {
            *phase = LoginPhase::BackendLogin;
            let result = tokio::select! {
                biased;
                _ = client_slot.cancelled() => return Ok(PreparedConnection::Done),
                _ = rt.control.shutdown_refuses_work() => {
                    reject_with(socket, "57P01", "server shutting down").await;
                    return Ok(PreparedConnection::Done);
                },
                deadline = rt.login_deadline(Instant::now(), |config| {
                    let limits = Limits::for_login(config, &login)?;
                    let wait = (!limits.query_wait.is_zero())
                        .then_some((limits.query_wait, "query_wait_timeout"));
                    Ok(limits.query_while_waiting.map(|d| (d, "query_timeout"))
                        .into_iter().chain(wait).min_by_key(|(duration, _)| *duration))
                }) => Err(io::Error::new(io::ErrorKind::TimedOut, deadline?)),
                result = pool.clone().login_fresh(login.clone()) => result,
            };
            *phase = LoginPhase::FrontendWelcome;
            match result {
                Ok(welcome) => welcome,
                Err(error) => {
                    reject(socket, &error).await;
                    return Ok(PreparedConnection::Done);
                }
            }
        }
    };
    pool.maintain_min_pool_size(Arc::clone(&login));
    let frames = match welcome.client_frames(&mut client) {
        Ok(frames) => frames,
        Err(error) => {
            reject(socket, &error).await;
            return Ok(PreparedConnection::Done);
        }
    };
    let mut frames = client_welcome(&frames, route.pool_mode(), max_prepared);
    let ready = frames
        .iter()
        .rposition(|message| frame_kind(message) == b'Z')
        .unwrap_or(frames.len());
    let (cancel_key, cancel_binding) = loop {
        let key = CancelKey::random()?;
        let binding = Arc::new(CancelBinding::new());
        if rt.control.register_cancel_key(key, Arc::clone(&binding)) {
            break (key, binding);
        }
    };
    let registration =
        CancelRegistration::new(rt.control.clone(), cancel_key, Arc::clone(&cancel_binding));
    frames.insert(ready, cancel_key.backend_key_data()?);
    match write_frontend_welcome(socket, &frames, &mut client_slot, &rt.control).await {
        WelcomeWriteOutcome::Complete => {}
        WelcomeWriteOutcome::Cancelled | WelcomeWriteOutcome::Failed => {
            return Ok(PreparedConnection::Done);
        }
        WelcomeWriteOutcome::Shutdown => {
            reject_with(socket, "57P01", "server shutting down").await;
            return Ok(PreparedConnection::Done);
        }
    }
    client_slot.mark_login_complete();
    let frontend = socket_slot.take().expect("frontend socket is available");
    let (reader, writer) = tokio::io::split(frontend);
    let session = Session {
        runtime: Arc::clone(&rt),
        control: rt.control.clone(),
        database: route.name.clone(),
        pool_user: route.user.clone(),
        pool,
        login,
        welcome,
        client,
        client_slot,
        limits,
        query_wait_notify,
        wait_notification_sent: false,
        statements: ClientStatements::new(),
        exchange: Exchange::new(),
        last_client_at: Instant::now(),
        checkout_started: Instant::now(),
        config_changes,
        client_reader: FrameReader::new(reader),
        client_writer: writer,
        to_client: BytesMut::new(),
        inbox: VecDeque::new(),
        backend: None,
        to_backend: BytesMut::new(),
        flow: Flow::default(),
        checkout: None,
        cancel_binding,
        cancel_deferred_detach: false,
        _cancel_registration: registration,
        _admission: admission,
    };
    Ok(PreparedConnection::Session(Box::new(session)))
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
    query_while_waiting: Option<Duration>,
    query_wait: Duration,
}

impl Limits {
    fn for_login(config: &TxnConfig, login: &Login) -> io::Result<Self> {
        let database = config
            .databases
            .get(&login.database)
            .or_else(|| config.databases.get("*"));
        let user = config.users.get(&login.user);
        let user_timeout = |name: &str| {
            let options = user
                .filter(|options| options.contains_key(name))
                .unwrap_or(&config.options);
            limit(options, name)
        };
        let wait_options = [user, database]
            .into_iter()
            .flatten()
            .find(|options| options.contains_key("query_wait_timeout"))
            .unwrap_or(&config.options);
        Ok(Self {
            client_idle: user_timeout("client_idle_timeout")?,
            idle_transaction: user_timeout("idle_transaction_timeout")?,
            transaction: user_timeout("transaction_timeout")?,
            query: user_timeout("query_timeout")?,
            query_while_waiting: limit(&config.options, "query_timeout")?,
            query_wait: duration_option(
                wait_options,
                "query_wait_timeout",
                Duration::from_secs(120),
            )?,
        })
    }
}

fn query_wait_notify(options: &HashMap<String, String>) -> io::Result<Duration> {
    let seconds = match options.get("query_wait_notify") {
        Some(value) => value.parse::<u64>().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("query_wait_notify must be a whole number of seconds: {value}"),
            )
        })?,
        None => DEFAULT_QUERY_WAIT_NOTIFY.as_secs(),
    };
    Ok(Duration::from_secs(seconds))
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

    fn start_request(&mut self) {
        if self.ready_expected == 0 && self.request_started.is_none() {
            self.request_started = Some(Instant::now());
        }
    }

    fn begin_request(&mut self) {
        self.start_request();
        self.ready_expected += 1;
    }
}

struct Session {
    runtime: Arc<Runtime>,
    control: Control,
    database: String,
    pool_user: String,
    pool: Arc<Pool>,
    login: Arc<Login>,
    welcome: Arc<Welcome>,
    client: Vars,
    client_slot: ClientSlot,
    limits: Limits,
    query_wait_notify: Duration,
    wait_notification_sent: bool,
    statements: ClientStatements,
    exchange: Exchange,
    last_client_at: Instant,
    checkout_started: Instant,
    config_changes: watch::Receiver<()>,
    client_reader: FrameReader<ReadHalf<BoxStream>>,
    client_writer: WriteHalf<BoxStream>,
    to_client: BytesMut,
    inbox: VecDeque<Bytes>,
    backend: Option<Backend>,
    to_backend: BytesMut,
    flow: Flow,
    checkout: Option<CheckoutFuture>,
    cancel_binding: Arc<CancelBinding>,
    cancel_deferred_detach: bool,
    _cancel_registration: CancelRegistration,
    _admission: ClientAdmission,
}

enum Event {
    Done,
    Timer,
    ConfigChanged,
    Client(io::Result<Option<Bytes>>),
    Backend(io::Result<Option<Bytes>>),
    ToClient(io::Result<usize>),
    ToBackend(io::Result<usize>),
    Checkout(io::Result<Box<Backend>>),
    CancelCycleComplete,
    Cancelled,
}

#[derive(Debug, Eq, PartialEq)]
enum Step {
    Continue,
    Close,
}

impl Session {
    async fn run(mut self) -> io::Result<()> {
        let outcome = self.pump().await;
        self.cancel_binding.unassign().await;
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
            let cancel_deferred_detach = self.cancel_deferred_detach;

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
                _ = self.cancel_binding.wait_for_cancel_complete(), if cancel_deferred_detach => {
                    Event::CancelCycleComplete
                }
                _ = self.control.shutdown_refuses_work(), if cancel_deferred_detach => Event::Cancelled,
                _ = self.client_slot.cancelled() => Event::Cancelled,
                _ = self.config_changes.changed() => Event::ConfigChanged,
                _ = sleep_until(deadline.map_or_else(tokio::time::Instant::now, tokio::time::Instant::from_std)),
                    if deadline.is_some() => Event::Timer,
                else => Event::Done,
            };

            match event {
                Event::Done => return Ok(()),
                Event::Cancelled => return Ok(()),
                Event::CancelCycleComplete => {
                    self.cancel_deferred_detach = false;
                    if self.backend.is_some() && self.flow.is_idle() && self.exchange.is_idle() {
                        self.detach().await?;
                    }
                }
                Event::ConfigChanged => self.refresh_timeouts()?,
                Event::Timer => {
                    let now = Instant::now();
                    if self.wait_notify_expired(now) {
                        self.to_client.extend_from_slice(&wait_notice());
                        self.wait_notification_sent = true;
                    }
                    if let Some(message) = self.expire(now) {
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
                    if self.backend.is_some() || !matches!(frame_kind(&message), b'S' | b'H') {
                        self.flow.start_request();
                    }
                    if !self.begin_cancel_request(&message).await? {
                        return Ok(());
                    }
                    if self.checkout.is_some() {
                        self.inbox.push_back(message);
                    } else if self.on_client(message).await? == Step::Close {
                        return Ok(());
                    }
                }
                Event::Client(_) => return Ok(()),
                Event::Backend(Ok(Some(message))) => self.on_backend(message).await?,
                Event::Backend(Ok(None)) => {
                    log(Level::Log, "closing because: server conn crashed?");
                    return Err(backend_closed());
                }
                Event::Backend(Err(error)) => {
                    if error.kind() != io::ErrorKind::InvalidData {
                        log(Level::Log, "closing because: server conn crashed?");
                    }
                    return Err(error);
                }
                Event::ToClient(Ok(0)) | Event::ToClient(Err(_)) => return Ok(()),
                Event::ToClient(Ok(written)) => self.to_client.advance(written),
                Event::ToBackend(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "could not write to PostgreSQL",
                    ));
                }
                Event::ToBackend(Ok(written)) => {
                    self.to_backend.advance(written);
                    if self.to_backend.is_empty()
                        && let Err(error) = self
                            .cancel_binding
                            .activate_request(self.cancel_wait_timeout())
                            .await
                    {
                        log(
                            Level::Log,
                            format!("could not dispatch PostgreSQL cancel: {error}"),
                        );
                    }
                }
                Event::ToBackend(Err(error)) => return Err(error),
                Event::Checkout(Ok(backend)) => {
                    self.checkout = None;
                    self.attach(*backend).await?;
                    if self.drain_inbox().await? == Step::Close {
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
        self.control.record_assignment(
            &self.database,
            &self.pool_user,
            self.checkout_started.elapsed(),
        );
        self.client_slot.set_state(ClientState::Active);
        self.backend = Some(backend);
        self.exchange = Exchange::new();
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

    async fn on_client(&mut self, message: Bytes) -> io::Result<Step> {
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
        self.forward(message).await?;
        Ok(Step::Continue)
    }

    /// Sends one client message through the statement translator. The
    /// translator may add backend messages or local replies, and it counts
    /// as one request for every Query, FunctionCall, or Sync sent.
    async fn forward(&mut self, message: Bytes) -> io::Result<()> {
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
        let cancel_target = if out.to_backend.is_empty() {
            None
        } else {
            Some(CancelTarget::new(
                backend.endpoint.clone(),
                backend.backend_key,
                self.pool.route_snapshot(),
                self.pool.cancel_capacity(),
            )?)
        };
        self.client_slot
            .set_prepared_statements(self.statements.len());
        backend
            .server
            .set_prepared_statements(backend.statements.len());

        self.control
            .record_client_bytes(&self.database, &self.pool_user, received);
        self.record_counts(out.counts);
        for frame in out.to_backend {
            self.count_request(&frame);
            self.control
                .record_server_bytes(&self.database, &self.pool_user, frame.len() as u64);
            self.to_backend.extend_from_slice(&frame);
        }
        for frame in out.to_client {
            self.to_client.extend_from_slice(&frame);
        }
        if let Some(target) = cancel_target {
            self.cancel_binding.bind_target(target).await;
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

    async fn begin_cancel_request(&mut self, message: &[u8]) -> io::Result<bool> {
        if matches!(frame_kind(message), b'Q' | b'F' | b'E') {
            while self.cancel_binding.cancel_in_flight().await {
                let binding = Arc::clone(&self.cancel_binding);
                let control = self.control.clone();
                tokio::select! {
                    _ = binding.wait_for_cancel_complete() => {},
                    _ = self.client_slot.cancelled() => return Ok(false),
                    _ = control.shutdown_refuses_work() => return Ok(false),
                }
                if self.backend.is_some() && self.flow.is_idle() && self.exchange.is_idle() {
                    self.cancel_deferred_detach = false;
                    self.detach().await?;
                }
            }
            return Ok(self.cancel_binding.begin_request().await);
        }
        Ok(true)
    }

    fn cancel_wait_timeout(&self) -> Duration {
        let config = self
            .runtime
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        match duration_option(
            &config.options,
            "cancel_wait_timeout",
            DEFAULT_CANCEL_WAIT_TIMEOUT,
        ) {
            Ok(timeout) => timeout,
            Err(error) => {
                log(
                    Level::Warning,
                    format!("invalid cancel_wait_timeout: {error}"),
                );
                DEFAULT_CANCEL_WAIT_TIMEOUT
            }
        }
    }

    fn record_counts(&self, counts: Counts) {
        for _ in 0..counts.client_parse {
            self.control.record_prepared(
                &self.database,
                &self.pool_user,
                PreparedEvent::ClientParse,
            );
        }
        for _ in 0..counts.server_parse {
            self.control.record_prepared(
                &self.database,
                &self.pool_user,
                PreparedEvent::ServerParse,
            );
        }
        for _ in 0..counts.bind {
            self.control
                .record_prepared(&self.database, &self.pool_user, PreparedEvent::Bind);
        }
    }

    async fn on_backend(&mut self, message: Bytes) -> io::Result<()> {
        let kind = frame_kind(&message);
        let frames = {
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
            self.exchange.server_frame(
                &mut self.statements,
                &mut backend.statements,
                self.runtime.max_prepared_statements(),
                message.clone(),
            )?
        };
        self.client_slot
            .set_prepared_statements(self.statements.len());
        if let Some(backend) = self.backend.as_ref() {
            backend
                .server
                .set_prepared_statements(backend.statements.len());
        }

        for frame in &frames {
            self.to_client.extend_from_slice(frame);
        }
        if kind == b'Z' {
            self.on_ready(&message).await?;
        }
        Ok(())
    }

    /// A ReadyForQuery settles one request. The backend is released when the
    /// session is idle and the translator has no pending work.
    async fn on_ready(&mut self, message: &[u8]) -> io::Result<()> {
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
            self.control
                .record_query(&self.database, &self.pool_user, started.elapsed());
            self.cancel_binding.clear_request().await;
        }
        if status == b'I'
            && let Some(started) = self.flow.transaction_started.take()
        {
            self.control
                .record_transaction(&self.database, &self.pool_user, started.elapsed());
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
            if !self.cancel_binding.cancel_in_flight().await {
                self.detach().await?;
            } else {
                self.cancel_deferred_detach = true;
            }
        } else if self.cancel_binding.cancel_in_flight().await {
            self.cancel_deferred_detach = true;
        }
        Ok(())
    }

    /// Returns the backend to the idle list. Anything left in its input or
    /// output buffer means the connection is out of step, so it is closed.
    async fn detach(&mut self) -> io::Result<()> {
        let Some(backend) = self.backend.take() else {
            return Ok(());
        };
        if !self.to_backend.is_empty() || !backend.socket.reader.buffer_is_empty() {
            self.cancel_binding.unassign().await;
            drop(backend);
            return Err(protocol_error("PostgreSQL sent data after ReadyForQuery"));
        }
        let ambiguous_cancel = self.cancel_binding.unassign().await;
        if ambiguous_cancel {
            drop(backend);
        } else {
            self.pool.release_after_transaction(backend);
        }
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
        let config = self
            .runtime
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        self.limits = Limits::for_login(&config, &self.login)?;
        self.query_wait_notify = query_wait_notify(&config.options)?;
        self.wait_notification_sent = false;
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
                // The session timer starts at the frontend request, so a
                // pool-local timeout would use a later and possibly different
                // user deadline.
                pool.checkout_with_timeout(login, Duration::ZERO).await
            };
            let result = tokio::select! {
                biased;
                _ = control.shutdown_refuses_work() => Err(shutdown_error()),
                result = checkout => result,
            };
            result.map(Box::new)
        }));
        Ok(())
    }

    async fn drain_inbox(&mut self) -> io::Result<Step> {
        while let Some(message) = self.inbox.pop_front() {
            if self.on_client(message).await? == Step::Close {
                return Ok(Step::Close);
            }
        }
        Ok(Step::Continue)
    }

    /// Session timers that apply in the current state. Each one follows the
    /// upstream rule for when it counts.
    fn timers(&self) -> [Option<(Instant, &'static str)>; 5] {
        let flow = &self.flow;
        let waiting_for_server = flow.ready_expected > 0;
        let client_idle = self
            .limits
            .client_idle
            .filter(|_| self.backend.is_none() && !waiting_for_server && self.checkout.is_none())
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
        let query_wait = match (self.limits.query_wait, flow.request_started) {
            (limit, Some(started)) if self.checkout.is_some() && !limit.is_zero() => {
                Some((started + limit, "query_wait_timeout"))
            }
            _ => None,
        };
        let query_limit = if self.checkout.is_some() {
            self.limits.query_while_waiting
        } else {
            self.limits.query
        };
        let query = match (query_limit, flow.request_started) {
            (Some(limit), Some(started)) => Some((started + limit, "query timeout")),
            _ => None,
        };
        [
            client_idle,
            query,
            query_wait,
            idle_transaction,
            transaction,
        ]
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.timers()
            .iter()
            .flatten()
            .map(|(deadline, _)| *deadline)
            .chain(self.wait_notify_deadline())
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

    fn wait_notify_deadline(&self) -> Option<Instant> {
        if self.checkout.is_none()
            || self.wait_notification_sent
            || self.query_wait_notify.is_zero()
        {
            return None;
        }
        // PgBouncer compares an integer-second age with a strict `>` check.
        self.checkout_started.checked_add(
            self.query_wait_notify
                .saturating_add(Duration::from_secs(1)),
        )
    }

    fn wait_notify_expired(&self, now: Instant) -> bool {
        self.wait_notify_deadline()
            .is_some_and(|deadline| now >= deadline)
    }

    fn refresh_timeouts(&mut self) -> io::Result<()> {
        let config = self
            .runtime
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        self.limits = Limits::for_login(&config, &self.login)?;
        self.query_wait_notify = query_wait_notify(&config.options)?;
        Ok(())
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

fn wait_notice() -> Bytes {
    let mut body = Vec::new();
    for (kind, value) in [
        (b'S', "NOTICE"),
        (b'C', "00000"),
        (
            b'M',
            "No server connection available in postgres backend, client being queued",
        ),
    ] {
        body.push(kind);
        body.extend(value.bytes().filter(|byte| *byte != 0));
        body.push(0);
    }
    body.push(0);
    frame(b'N', &body).expect("short wait notice fits in a frame")
}
