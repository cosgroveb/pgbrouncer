//! Runtime control for transaction pooling: the client and server registry,
//! per-database statistics, pause and shutdown gates, and the admin console.
//!
//! SHOW commands read current configuration and runtime counters. SHOW DATABASES
//! includes a synthetic row for the built-in admin console database.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::io::{AsyncWriteExt, split};
use tokio::sync::{Notify, watch};

use crate::protocol::{self, FrameReader};
use crate::transaction::{BoxStream, Runtime};
use crate::txn_cancel::{CancelBinding, CancelKey};
use crate::txn_capacity::BackendCapacity;
use crate::txn_config::{Level, civil_from_days, log};
use crate::txn_pool::Pool;
use crate::txn_startup::Login;

const ADMIN_DATABASE: &str = "pgbouncer";
const ADMIN_USER: &str = "pgbouncer";
const DEFAULT_SQLSTATE: &str = "08P01";
const SHUTTING_DOWN: &str = "server shutting down";

/// Commands that upstream PgBouncer accepts but this runtime does not implement.
/// They fail with an explicit error instead of a fake result.
const UNSUPPORTED_COMMANDS: &[&str] = &["select"];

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
    ("max_prepared_statements", check_count),
    ("server_check_query", check_text),
    ("server_reset_query", check_text),
    ("server_reset_query_always", check_boolean),
    ("load_balance_hosts", check_load_balance_hosts),
    ("target_session_attrs", check_target_session_attrs),
    ("auth_type", check_auth_type),
    ("admin_users", check_text),
    ("stats_users", check_text),
    ("client_tls_sslmode", check_client_tls_sslmode),
    ("server_tls_sslmode", check_server_tls_sslmode),
    ("server_tls_ca_file", check_text),
    ("server_tls_cert_file", check_text),
    ("server_tls_key_file", check_text),
    ("ignore_startup_parameters", check_text),
    ("verbose", check_count),
];

const DATABASE_COLUMNS: &[(&str, Kind)] = &[
    ("name", Kind::Text),
    ("host", Kind::Text),
    ("port", Kind::Int4),
    ("database", Kind::Text),
    ("force_user", Kind::Text),
    ("pool_size", Kind::Int4),
    ("min_pool_size", Kind::Int4),
    ("reserve_pool_size", Kind::Int4),
    ("server_lifetime", Kind::Int4),
    ("pool_mode", Kind::Text),
    ("load_balance_hosts", Kind::Text),
    ("max_connections", Kind::Int4),
    ("current_connections", Kind::Int4),
    ("max_client_connections", Kind::Int4),
    ("current_client_connections", Kind::Int4),
    ("paused", Kind::Int4),
    ("disabled", Kind::Int4),
    ("target_session_attrs", Kind::Text),
];

const USER_COLUMNS: &[(&str, Kind)] = &[
    ("name", Kind::Text),
    ("pool_size", Kind::Text),
    ("reserve_pool_size", Kind::Text),
    ("pool_mode", Kind::Text),
    ("max_user_connections", Kind::Int4),
    ("current_connections", Kind::Int4),
    ("max_user_client_connections", Kind::Int4),
    ("current_client_connections", Kind::Int4),
];

const POOL_COLUMNS: &[(&str, Kind)] = &[
    ("database", Kind::Text),
    ("user", Kind::Text),
    ("cl_active", Kind::Int4),
    ("cl_waiting", Kind::Int4),
    ("sv_active", Kind::Int4),
    ("sv_idle", Kind::Int4),
    ("sv_login", Kind::Int4),
    ("maxwait", Kind::Int4),
    ("maxwait_us", Kind::Int4),
    ("pool_mode", Kind::Text),
    ("load_balance_hosts", Kind::Text),
    ("target_session_attrs", Kind::Text),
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
                cancel_keys: Mutex::new(HashMap::new()),
                backend_capacity: BackendCapacity::default(),
                pools: Mutex::new(Vec::new()),
                gate,
                changed: Notify::new(),
                started: Instant::now(),
                client_ids: AtomicU64::new(0),
                server_ids: AtomicU64::new(0),
                admission_counts: Mutex::new(ClientAdmissionCounts::default()),
            }),
        }
    }

    pub(crate) fn backend_capacity(&self) -> BackendCapacity {
        self.shared.backend_capacity.clone()
    }

    /// Returns every allocated backend slot for one logical database.
    pub(crate) fn backend_connections_for_database(&self, database: &str) -> usize {
        self.shared.backend_capacity.database_connections(database)
    }

    /// Returns every allocated backend slot for one backend user.
    pub(crate) fn backend_connections_for_user(&self, user: &str) -> usize {
        self.shared.backend_capacity.user_connections(user)
    }

    /// Adds a pool to the weak catalog used to evict idle servers across pools.
    pub(crate) fn register_pool(&self, pool: Weak<Pool>) {
        let mut pools = self
            .shared
            .pools
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pools.retain(|entry| entry.strong_count() != 0);
        pools.push(pool);
    }

    /// Evicts the oldest idle backend in a logical database, if one exists.
    pub(crate) fn evict_oldest_idle_for_database(&self, database: &str) -> Option<Duration> {
        self.evict_oldest_idle(Some(database), None, None)
    }

    /// Evicts the oldest idle backend in a logical database except from one pool.
    pub(crate) fn evict_oldest_idle_for_database_excluding(
        &self,
        database: &str,
        pool_id: u64,
    ) -> Option<Duration> {
        self.evict_oldest_idle(Some(database), None, Some(pool_id))
    }

    /// Evicts the oldest idle backend for a backend user, if one exists.
    pub(crate) fn evict_oldest_idle_for_user(&self, user: &str) -> Option<Duration> {
        self.evict_oldest_idle(None, Some(user), None)
    }

    /// Evicts the oldest idle backend for a backend user except from one pool.
    pub(crate) fn evict_oldest_idle_for_user_excluding(
        &self,
        user: &str,
        pool_id: u64,
    ) -> Option<Duration> {
        self.evict_oldest_idle(None, Some(user), Some(pool_id))
    }

    fn evict_oldest_idle(
        &self,
        database: Option<&str>,
        user: Option<&str>,
        excluded_pool: Option<u64>,
    ) -> Option<Duration> {
        let pools = {
            let mut catalog = self
                .shared
                .pools
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            catalog.retain(|pool| pool.strong_count() != 0);
            catalog.iter().filter_map(Weak::upgrade).collect::<Vec<_>>()
        };
        let candidate = pools
            .into_iter()
            .filter_map(|pool| {
                if excluded_pool.is_some_and(|id| pool.capacity_id() == id) {
                    return None;
                }
                pool.oldest_idle_for(database, user)
                    .map(|time| (time, pool))
            })
            .min_by_key(|(time, _)| *time);
        candidate.and_then(|(time, pool)| pool.evict_oldest_idle_at(time))
    }

    /// Reserves one process-wide client slot until the returned guard drops.
    #[cfg(test)]
    pub fn try_admit_client(&self, max: usize) -> Option<ClientAdmission> {
        let mut admission = self.admit_pending_client();
        if !self.try_promote_client(&mut admission, max) {
            return None;
        }
        Some(admission)
    }

    /// Counts an accepted frontend before it sends a startup packet.
    pub fn admit_pending_client(&self) -> ClientAdmission {
        self.shared.admission_counts().total += 1;
        ClientAdmission {
            shared: Arc::clone(&self.shared),
            counted: true,
            database: None,
            user: None,
        }
    }

    /// Applies max_client_conn to a startup packet after the socket has already
    /// entered the process-wide active count. Other accepted sockets, including
    /// silent pre-startup sockets, consume capacity.
    pub fn try_promote_client(&self, admission: &mut ClientAdmission, max: usize) -> bool {
        debug_assert!(admission.counted);
        let mut counts = self.shared.admission_counts();
        if counts.total > max {
            counts.total -= 1;
            admission.counted = false;
            return false;
        }
        true
    }

    /// Adds database and login-user reservations to a global admission.
    /// Both limits are checked under one lock so concurrent logins cannot exceed
    /// either cap.
    pub fn try_admit_scoped_client(
        &self,
        admission: &mut ClientAdmission,
        database: &str,
        max_database: usize,
        login_user: &str,
        max_user: usize,
    ) -> Result<(), ClientLimitExceeded> {
        debug_assert!(admission.counted);
        debug_assert!(admission.database.is_none() && admission.user.is_none());
        let mut counts = self.shared.admission_counts();
        if max_database != 0
            && counts.databases.get(database).copied().unwrap_or_default() >= max_database
        {
            return Err(ClientLimitExceeded::Database);
        }
        if max_user != 0 && counts.users.get(login_user).copied().unwrap_or_default() >= max_user {
            return Err(ClientLimitExceeded::User);
        }
        *counts.databases.entry(database.to_owned()).or_default() += 1;
        *counts.users.entry(login_user.to_owned()).or_default() += 1;
        admission.database = Some(database.to_owned());
        admission.user = Some(login_user.to_owned());
        Ok(())
    }

    /// Counts an admin-console login in SHOW DATABASES and SHOW USERS, while
    /// allowing it to exceed either scoped client cap.
    pub fn admit_scoped_admin_client(
        &self,
        admission: &mut ClientAdmission,
        database: &str,
        login_user: &str,
    ) {
        debug_assert!(admission.counted);
        debug_assert!(admission.database.is_none() && admission.user.is_none());
        let mut counts = self.shared.admission_counts();
        *counts.databases.entry(database.to_owned()).or_default() += 1;
        *counts.users.entry(login_user.to_owned()).or_default() += 1;
        admission.database = Some(database.to_owned());
        admission.user = Some(login_user.to_owned());
    }

    fn client_admission_counts(&self) -> ClientAdmissionCounts {
        self.shared.admission_counts().clone()
    }

    /// Returns whether a registered frontend currently uses a database.
    pub fn has_clients_for_database(&self, database: &str) -> bool {
        self.shared
            .registry()
            .clients
            .values()
            .any(|client| client.info.database == database)
    }

    /// Returns whether a backend connection currently belongs to a database.
    pub fn has_servers_for_database(&self, database: &str) -> bool {
        self.shared
            .registry()
            .servers
            .values()
            .any(|server| server.info.database == database)
    }

    /// Returns whether a registered frontend currently uses a database/user pool.
    pub fn has_clients_for_pool(&self, database: &str, backend_user: &str) -> bool {
        self.shared
            .registry()
            .clients
            .values()
            .any(|client| client.info.database == database && client.info.pool_user == backend_user)
    }

    /// Returns whether an established backend belongs to a database/user pool.
    pub fn has_connected_servers_for_pool(&self, database: &str, backend_user: &str) -> bool {
        self.shared.registry().servers.values().any(|server| {
            server.info.database == database
                && server.info.user == backend_user
                && matches!(server.state, ServerState::Idle | ServerState::Active)
        })
    }

    /// Adds a frontend cancellation key only when it is not already in use.
    pub fn register_cancel_key(&self, key: CancelKey, binding: Arc<CancelBinding>) -> bool {
        let mut keys = self
            .shared
            .cancel_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if keys.contains_key(&key) {
            return false;
        }
        keys.insert(key, binding);
        true
    }

    /// Returns the binding for a frontend CancelRequest key.
    pub fn lookup_cancel_key(&self, key: CancelKey) -> Option<Arc<CancelBinding>> {
        self.shared
            .cancel_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned()
    }

    /// Removes a key only when it still points to the same session binding.
    pub fn unregister_cancel_key(&self, key: CancelKey, binding: &Arc<CancelBinding>) {
        let mut keys = self
            .shared
            .cancel_keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if keys
            .get(&key)
            .is_some_and(|registered| Arc::ptr_eq(registered, binding))
        {
            keys.remove(&key);
        }
    }

    /// Registers a logged-in client. Counts one client login for the database.
    /// Dropping the returned slot removes the client from the registry.
    pub fn register_client(&self, info: ClientInfo) -> ClientSlot {
        self.register_client_with_state(info, ClientState::Idle, true)
    }

    /// Registers an authenticated client that is still waiting for its first
    /// backend welcome. It is visible to admin commands but does not count as
    /// a completed client login.
    pub fn register_pending_client(&self, info: ClientInfo) -> ClientSlot {
        self.register_client_with_state(info, ClientState::Waiting, false)
    }

    fn register_client_with_state(
        &self,
        info: ClientInfo,
        state: ClientState,
        login_complete: bool,
    ) -> ClientSlot {
        let id = self.shared.client_ids.fetch_add(1, Ordering::Relaxed) + 1;
        let now = SystemTime::now();
        let (kill_sender, kill_receiver) = watch::channel(false);
        {
            let mut registry = self.shared.registry();
            if login_complete {
                registry
                    .stats_for(&info.database, &info.pool_user)
                    .client_logins += 1;
            }
            registry.clients.insert(
                id,
                ClientEntry {
                    info,
                    connect_time: now,
                    request_time: now,
                    state,
                    waiting_since: (state == ClientState::Waiting).then(Instant::now),
                    prepared_statements: 0,
                    login_complete,
                    kill_sender,
                },
            );
        }
        ClientSlot {
            id,
            shared: Arc::clone(&self.shared),
            kill_receiver,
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
                remote_pid: 0,
                dns_stale: None,
            },
        );
        ServerSlot {
            id,
            shared: Arc::clone(&self.shared),
        }
    }

    /// Records a server assignment and the time the client waited for it.
    pub fn record_assignment(&self, database: &str, user: &str, waited: Duration) {
        let mut registry = self.shared.registry();
        let stats = registry.stats_for(database, user);
        stats.server_assignments += 1;
        stats.wait_micros += micros(waited);
    }

    /// Records one completed transaction.
    pub fn record_transaction(&self, database: &str, user: &str, duration: Duration) {
        let mut registry = self.shared.registry();
        let stats = registry.stats_for(database, user);
        stats.transactions += 1;
        stats.transaction_micros += micros(duration);
    }

    /// Records one query. Use this for each simple or extended-protocol execution.
    pub fn record_query(&self, database: &str, user: &str, duration: Duration) {
        let mut registry = self.shared.registry();
        let stats = registry.stats_for(database, user);
        stats.queries += 1;
        stats.query_micros += micros(duration);
    }

    /// Records bytes received from clients.
    pub fn record_client_bytes(&self, database: &str, user: &str, bytes: u64) {
        self.shared
            .registry()
            .stats_for(database, user)
            .client_bytes += bytes;
    }

    /// Records bytes sent to servers.
    pub fn record_server_bytes(&self, database: &str, user: &str, bytes: u64) {
        self.shared
            .registry()
            .stats_for(database, user)
            .server_bytes += bytes;
    }

    /// Records one prepared-statement event: a client Parse, a server Parse, or a Bind.
    pub fn record_prepared(&self, database: &str, user: &str, event: PreparedEvent) {
        let mut registry = self.shared.registry();
        let stats = registry.stats_for(database, user);
        match event {
            PreparedEvent::ClientParse => stats.client_parses += 1,
            PreparedEvent::ServerParse => stats.server_parses += 1,
            PreparedEvent::Bind => stats.binds += 1,
        }
    }

    /// Forgets totals owned by one database/user pool after the pool retires.
    pub fn forget_pool_stats(&self, database: &str, user: &str) {
        self.shared
            .registry()
            .stats
            .remove(&(database.to_owned(), user.to_owned()));
    }

    /// Forgets every user pool's totals when an auto-database is removed.
    pub fn forget_database_stats(&self, database: &str) {
        self.shared
            .registry()
            .stats
            .retain(|(name, _), _| name != database);
    }

    /// Forgets the administrative state of an auto-database that no longer exists.
    pub fn forget_auto_database(&self, database: &str) {
        self.forget_database_stats(database);
        self.modify_gate(|gate| {
            gate.disabled.remove(database);
            gate.paused.remove(database);
        });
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

    /// Closes admission for new backend checkouts and records a pause.
    /// A whole-pool pause fails when it is already active. A database pause is
    /// idempotent, matching the upstream command behavior.
    pub fn begin_pause(&self, database: Option<&str>) -> Result<(), String> {
        match database {
            None => self.modify_gate(|gate| {
                if std::mem::replace(&mut gate.paused_all, true) {
                    Err("already paused".to_owned())
                } else {
                    Ok(())
                }
            }),
            Some(database) => self.modify_gate(|gate| {
                if gate.paused_all {
                    return Err("already paused".to_owned());
                }
                gate.paused.insert(database.to_owned());
                Ok(())
            }),
        }
    }

    /// Pauses pools for KILL. The global pause blocks KILL, while a
    /// database-specific pause can be reused for another KILL.
    pub fn begin_kill(&self, database: Option<&str>) -> Result<(), String> {
        self.modify_gate(|gate| {
            if gate.paused_all {
                return Err("already paused".to_owned());
            }
            match database {
                None => return Err("a database list is required".to_owned()),
                Some(database) => {
                    gate.paused.insert(database.to_owned());
                }
            }
            Ok(())
        })
    }

    /// Pauses every configured database for KILL without creating a global
    /// pause mode, so each database can resume independently.
    pub fn begin_kill_all(&self, databases: &[String]) -> Result<(), String> {
        self.modify_gate(|gate| {
            if gate.paused_all {
                return Err("already paused".to_owned());
            }
            gate.paused.extend(
                databases
                    .iter()
                    .filter(|database| database.as_str() != ADMIN_DATABASE)
                    .cloned(),
            );
            Ok(())
        })
    }

    /// Reopens a paused pool. A whole-pool resume is refused during shutdown.
    pub fn resume(&self, database: Option<&str>) -> Result<(), String> {
        match database {
            None => self.modify_gate(|gate| {
                if gate.shutdown != ShutdownMode::None {
                    return Err("pooler is shutting down".to_owned());
                }
                if !gate.paused_all {
                    return Err("pooler is not paused".to_owned());
                }
                gate.paused_all = false;
                Ok(())
            }),
            Some(database) => self.modify_gate(|gate| {
                if gate.paused.remove(database) {
                    Ok(())
                } else {
                    Err(format!("database {database} is not paused"))
                }
            }),
        }
    }

    /// Prevents new clients from logging in to a database.
    pub fn disable_database(&self, database: &str) {
        self.modify_gate(|gate| gate.disabled.insert(database.to_owned()));
    }

    /// Allows new clients to log in to a database.
    pub fn enable_database(&self, database: &str) {
        self.modify_gate(|gate| gate.disabled.remove(database));
    }

    /// Returns whether the database refuses new client logins.
    pub fn database_disabled(&self, database: &str) -> bool {
        self.gate().disabled.contains(database)
    }

    /// Returns whether the whole pool or this database is paused.
    pub fn database_paused(&self, database: &str) -> bool {
        self.gate().is_paused(database)
    }

    /// Sends a close request to one registered client by its SHOW CLIENTS id.
    pub fn kill_client(&self, id: u64) -> bool {
        let sender = self
            .shared
            .registry()
            .clients
            .get(&id)
            .map(|client| client.kill_sender.clone());
        if let Some(sender) = sender {
            let _ = sender.send(true);
            true
        } else {
            false
        }
    }

    /// Sends close requests to clients in a pool. Admin-console clients stay
    /// connected when KILL applies to all pools.
    pub fn kill_clients(&self, database: Option<&str>) -> Vec<u64> {
        let clients: Vec<_> = self
            .shared
            .registry()
            .clients
            .iter()
            .filter(|client| {
                client.1.info.database != ADMIN_DATABASE
                    && database.is_none_or(|name| client.1.info.database == name)
            })
            .map(|(id, client)| (*id, client.kill_sender.clone()))
            .collect();
        let mut ids = Vec::with_capacity(clients.len());
        for (id, sender) in clients {
            let _ = sender.send(true);
            ids.push(id);
        }
        ids
    }

    /// Waits until the selected client sessions have removed their slots.
    pub async fn wait_clients_removed(&self, ids: &[u64]) {
        if ids.is_empty() {
            return;
        }
        loop {
            let changed = self.shared.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let remaining = {
                let registry = self.shared.registry();
                ids.iter().any(|id| registry.clients.contains_key(id))
            };
            if !remaining {
                return;
            }
            changed.await;
        }
    }

    /// Waits for server slots that belong to pool generations already marked
    /// obsolete by RECONNECT or RELOAD.
    pub async fn wait_close(&self, database: Option<&str>) {
        loop {
            let changed = self.shared.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let remaining = {
                let registry = self.shared.registry();
                registry.servers.values().any(|server| {
                    server.close_needed()
                        && server.info.database != ADMIN_DATABASE
                        && database.is_none_or(|name| server.info.database == name)
                })
            };
            if !remaining {
                return;
            }
            changed.await;
        }
    }

    /// Waits until the selected pools have no backend server slots.
    pub async fn wait_servers_closed(&self, database: Option<&str>) {
        loop {
            let changed = self.shared.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let remaining = {
                let registry = self.shared.registry();
                registry.servers.values().any(|server| {
                    server.info.database != ADMIN_DATABASE
                        && database.is_none_or(|name| server.info.database == name)
                })
            };
            if !remaining {
                return;
            }
            changed.await;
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

    /// Resolves when shutdown refuses new backend work. Existing clients may
    /// continue to check out servers during `WaitForClients`.
    pub async fn shutdown_refuses_work(&self) -> ShutdownMode {
        let mut gate = self.shared.gate.subscribe();
        loop {
            let mode = gate.borrow_and_update().shutdown;
            if matches!(mode, ShutdownMode::WaitForServers | ShutdownMode::Immediate) {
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
        let mut gate = self.shared.gate.subscribe();
        loop {
            let notified = self.shared.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let mode = gate.borrow_and_update().shutdown;
            if mode == ShutdownMode::None {
                if gate.changed().await.is_err() {
                    return ShutdownMode::None;
                }
                continue;
            }
            if self.drained(mode) {
                return mode;
            }
            tokio::select! {
                _ = notified => {},
                changed = gate.changed() => {
                    if changed.is_err() {
                        return ShutdownMode::None;
                    }
                }
            }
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
                if server.close_needed() {
                    "1".to_owned()
                } else {
                    "0".to_owned()
                },
                String::new(),
                String::new(),
                server.remote_pid.to_string(),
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
        for (database, stats) in registry.stats_by_database() {
            table.push(vec![
                database,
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
        for (database, stats) in registry.stats_by_database() {
            table.push(vec![
                database,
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
    kill_receiver: watch::Receiver<bool>,
}

impl ClientSlot {
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Completes when KILL or KILL_CLIENT requests this session to close.
    pub async fn cancelled(&mut self) {
        loop {
            if *self.kill_receiver.borrow_and_update() {
                return;
            }
            if self.kill_receiver.changed().await.is_err() {
                return;
            }
        }
    }

    pub fn set_state(&self, state: ClientState) {
        if let Some(client) = self.shared.registry().clients.get_mut(&self.id) {
            client.set_state(state);
        }
    }

    /// Counts a client login after the backend welcome reaches the frontend.
    /// Repeated calls do not change the login count.
    pub fn mark_login_complete(&self) {
        let mut registry = self.shared.registry();
        let (database, user) = {
            let Some(client) = registry.clients.get_mut(&self.id) else {
                return;
            };
            if client.login_complete {
                return;
            }
            client.login_complete = true;
            client.set_state(ClientState::Idle);
            (client.info.database.clone(), client.info.pool_user.clone())
        };
        registry.stats_for(&database, &user).client_logins += 1;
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
    pub fn set_dns_staleness(&self, flag: Arc<AtomicBool>) {
        if let Some(server) = self.shared.registry().servers.get_mut(&self.id) {
            server.dns_stale = Some(flag);
        }
    }

    /// Updates the actual peer address selected for a backend connection.
    pub fn set_endpoint(&self, remote_addr: String, remote_port: u16) {
        if let Some(server) = self.shared.registry().servers.get_mut(&self.id) {
            server.info.remote_addr = remote_addr;
            server.info.remote_port = remote_port;
        }
    }

    /// Updates the local socket endpoint used by a backend connection.
    pub fn set_local_endpoint(&self, local_addr: String, local_port: u16) {
        if let Some(server) = self.shared.registry().servers.get_mut(&self.id) {
            server.info.local_addr = local_addr;
            server.info.local_port = local_port;
        }
    }

    /// Updates the PostgreSQL process ID reported by SHOW SERVERS.
    pub fn set_remote_pid(&self, remote_pid: u32) {
        if let Some(server) = self.shared.registry().servers.get_mut(&self.id) {
            server.remote_pid = remote_pid;
        }
    }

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
    pub pool_user: String,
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
    pub close_needed: Arc<AtomicBool>,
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
    admission_counts: Mutex<ClientAdmissionCounts>,
    cancel_keys: Mutex<HashMap<CancelKey, Arc<CancelBinding>>>,
    backend_capacity: BackendCapacity,
    pools: Mutex<Vec<Weak<Pool>>>,
    gate: watch::Sender<Gate>,
    changed: Notify,
    started: Instant,
    client_ids: AtomicU64,
    server_ids: AtomicU64,
}

/// Holds a process-wide and optional database/user client admission.
pub struct ClientAdmission {
    shared: Arc<Shared>,
    counted: bool,
    database: Option<String>,
    user: Option<String>,
}

impl Drop for ClientAdmission {
    fn drop(&mut self) {
        let mut counts = self.shared.admission_counts();
        if self.counted {
            counts.total -= 1;
        }
        if let Some(database) = &self.database {
            decrement(&mut counts.databases, database);
        }
        if let Some(user) = &self.user {
            decrement(&mut counts.users, user);
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ClientLimitExceeded {
    Database,
    User,
}

#[derive(Clone, Debug, Default)]
struct ClientAdmissionCounts {
    total: usize,
    databases: HashMap<String, usize>,
    users: HashMap<String, usize>,
}

fn decrement(counts: &mut HashMap<String, usize>, key: &str) {
    let Some(count) = counts.get_mut(key) else {
        debug_assert!(false, "client admission counter is missing");
        return;
    };
    *count -= 1;
    if *count == 0 {
        counts.remove(key);
    }
}

impl Shared {
    fn registry(&self) -> MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn admission_counts(&self) -> MutexGuard<'_, ClientAdmissionCounts> {
        self.admission_counts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Default)]
struct Registry {
    clients: BTreeMap<u64, ClientEntry>,
    servers: BTreeMap<u64, ServerEntry>,
    stats: BTreeMap<(String, String), Totals>,
}

impl Registry {
    fn stats_for(&mut self, database: &str, user: &str) -> &mut Totals {
        self.stats
            .entry((database.to_owned(), user.to_owned()))
            .or_default()
    }

    fn stats_by_database(&self) -> BTreeMap<String, Totals> {
        let mut totals = BTreeMap::new();
        for ((database, _), pool_stats) in &self.stats {
            totals
                .entry(database.clone())
                .or_insert_with(Totals::default)
                .merge(*pool_stats);
        }
        totals
    }
}

struct ClientEntry {
    info: ClientInfo,
    connect_time: SystemTime,
    request_time: SystemTime,
    state: ClientState,
    waiting_since: Option<Instant>,
    prepared_statements: usize,
    login_complete: bool,
    kill_sender: watch::Sender<bool>,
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
    remote_pid: u32,
    dns_stale: Option<Arc<AtomicBool>>,
}

impl ServerEntry {
    fn close_needed(&self) -> bool {
        self.info.close_needed.load(Ordering::Relaxed)
            || self
                .dns_stale
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::Relaxed))
    }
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

impl Totals {
    fn merge(&mut self, other: Self) {
        self.server_assignments += other.server_assignments;
        self.transactions += other.transactions;
        self.transaction_micros += other.transaction_micros;
        self.queries += other.queries;
        self.query_micros += other.query_micros;
        self.client_bytes += other.client_bytes;
        self.server_bytes += other.server_bytes;
        self.wait_micros += other.wait_micros;
        self.client_parses += other.client_parses;
        self.server_parses += other.server_parses;
        self.binds += other.binds;
        self.client_logins += other.client_logins;
    }
}

#[derive(Clone, Debug, Default)]
struct Gate {
    paused_all: bool,
    paused: BTreeSet<String>,
    disabled: BTreeSet<String>,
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

    let admin = is_admin(&rt, &login, local_peer);
    if !admin
        && !rt
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .user_list_contains("stats_users", &login.user)
    {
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
    let mut admin_slot = rt.control.register_client(ClientInfo {
        user: login.user.clone(),
        pool_user: login.user.clone(),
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

    loop {
        let frame = tokio::select! {
            frame = reader.read_frame() => frame?,
            _ = admin_slot.cancelled() => break,
        };
        let Some(frame) = frame else {
            break;
        };
        match protocol::frame_kind(&frame) {
            b'Q' => {
                let query = query_text(protocol::frame_body(&frame))?;
                let reply = match parse_command(query) {
                    Ok(command) if admin || matches!(command, Command::Show(_)) => {
                        run_command(&rt, command, admin_slot.id()).await
                    }
                    Ok(_) => Err(CommandError::new("admin access needed")),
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
pub(crate) fn is_admin(rt: &Runtime, login: &Login, local_peer: Option<u32>) -> bool {
    if local_peer == Some(getuid()) && login.user == ADMIN_USER {
        return true;
    }
    let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
    config.user_list_contains("admin_users", &login.user)
}

fn query_text(body: &[u8]) -> io::Result<&str> {
    let end = body
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(body.len());
    std::str::from_utf8(&body[..end])
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "admin query is not UTF-8"))
}

async fn run_command(
    rt: &Runtime,
    command: Command,
    admin_client_id: u64,
) -> Result<Vec<u8>, CommandError> {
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
            if let Some(database) = database.as_deref() {
                check_database(rt, "pause", database)?;
            }
            rt.pause_pools(database.as_deref())
                .await
                .map_err(CommandError::new)?;
            Ok(command_complete("PAUSE")?)
        }
        Command::Resume(database) => {
            match database.as_deref() {
                Some(database) => log(Level::Log, format!("RESUME '{database}' command issued")),
                None => log(Level::Log, "RESUME command issued"),
            }
            if let Some(database) = database.as_deref() {
                check_database(rt, "resume", database)?;
            }
            rt.resume_pools(database.as_deref())
                .map_err(CommandError::new)?;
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
        Command::Disable(database) => {
            let database = database
                .as_deref()
                .ok_or_else(|| CommandError::new("a database is required"))?;
            check_database(rt, "disable", database)?;
            log(Level::Log, format!("DISABLE '{database}' command issued"));
            rt.control.disable_database(database);
            Ok(command_complete("DISABLE")?)
        }
        Command::Enable(database) => {
            let database = database
                .as_deref()
                .ok_or_else(|| CommandError::new("a database is required"))?;
            check_database(rt, "enable", database)?;
            log(Level::Log, format!("ENABLE '{database}' command issued"));
            rt.control.enable_database(database);
            Ok(command_complete("ENABLE")?)
        }
        Command::Kill(database) => {
            if let Some(database) = database.as_deref() {
                check_database(rt, "kill", database)?;
                log(Level::Log, format!("KILL '{database}' command issued"));
                rt.control
                    .begin_kill(Some(database))
                    .map_err(CommandError::new)?;
            } else {
                log(Level::Log, "KILL command issued");
                let mut databases: BTreeSet<String> = {
                    let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
                    config
                        .databases
                        .keys()
                        .filter(|database| database.as_str() != ADMIN_DATABASE)
                        .cloned()
                        .collect()
                };
                databases.extend(
                    rt.registry
                        .keys()
                        .into_iter()
                        .map(|(database, _)| database)
                        .filter(|database| database != ADMIN_DATABASE),
                );
                rt.control
                    .begin_kill_all(&databases.into_iter().collect::<Vec<_>>())
                    .map_err(CommandError::new)?;
            }
            rt.registry.kill(database.as_deref());
            let victims = rt.control.kill_clients(database.as_deref());
            rt.control.wait_clients_removed(&victims).await;
            rt.control.wait_servers_closed(database.as_deref()).await;
            Ok(command_complete("KILL")?)
        }
        Command::KillClient(client_id) => {
            let parsed = client_id
                .as_deref()
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| CommandError::new("invalid client pointer supplied"))?;
            if !rt.control.kill_client(parsed) {
                return Err(CommandError::new("client not found"));
            }
            if parsed != admin_client_id {
                rt.control.wait_clients_removed(&[parsed]).await;
            }
            Ok(command_complete("KILL_CLIENT")?)
        }
        Command::WaitClose(database) => {
            if let Some(database) = database.as_deref() {
                check_database(rt, "wait in", database)?;
                log(
                    Level::Log,
                    format!("WAIT_CLOSE '{database}' command issued"),
                );
            } else {
                log(Level::Log, "WAIT_CLOSE command issued");
            }
            rt.control.wait_close(database.as_deref()).await;
            Ok(command_complete("WAIT_CLOSE")?)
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
        "config" => config_table(rt),
        "databases" => database_table(rt)?,
        "users" => user_table(rt)?,
        "pools" => pool_table(rt)?,
        "clients" => rt.control.client_table(),
        "servers" => rt.control.server_table(),
        "stats" => rt.control.stats_table(),
        "stats_totals" => rt.control.stats_totals_table(),
        _ => return Err(CommandError::new(format!("unsupported SHOW item: {item}"))),
    };
    Ok(table.encode("SHOW")?)
}

fn config_table(rt: &Runtime) -> Table {
    let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
    let mut defaults = HashMap::new();
    crate::txn_config::set_transaction_defaults(&mut defaults);
    let mut table = Table::new(&[
        ("key", Kind::Text),
        ("value", Kind::Text),
        ("default", Kind::Text),
        ("changeable", Kind::Text),
    ]);
    for (key, value) in config.options.iter().collect::<BTreeMap<_, _>>() {
        let changeable = !crate::txn_config::NO_RELOAD_SETTINGS.contains(&key.as_str());
        table.push_nullable(vec![
            Some(key.clone()),
            Some(value.clone()),
            defaults.get(key).cloned(),
            Some(if changeable { "yes" } else { "no" }.to_owned()),
        ]);
    }
    table
}

fn database_table(rt: &Runtime) -> io::Result<Table> {
    let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
    let gate = rt.control.shared.gate.borrow().clone();
    let mut databases: BTreeSet<String> = config
        .databases
        .keys()
        .filter(|name| name.as_str() != "*")
        .cloned()
        .collect();
    databases.extend(rt.registry.auto_database_names());
    databases.remove(ADMIN_DATABASE);
    let admissions = rt.control.client_admission_counts();
    let mut table = Table::new(DATABASE_COLUMNS);
    let (admin_max_client_connections, _) = config.client_limits(ADMIN_DATABASE, "")?;
    let admin_current_client_connections = admissions
        .databases
        .get(ADMIN_DATABASE)
        .copied()
        .unwrap_or_default();
    let global_server_lifetime = crate::txn_config::duration_option(
        &config.options,
        "server_lifetime",
        Duration::from_secs(3600),
    )?
    .as_secs();
    table.push_nullable(vec![
        Some(ADMIN_DATABASE.to_owned()),
        None,
        Some(config.listen_port()?.to_string()),
        Some(ADMIN_DATABASE.to_owned()),
        Some(ADMIN_USER.to_owned()),
        Some("2".to_owned()),
        Some(config.effective_cap(None, "min_pool_size")?.to_string()),
        Some(config.effective_cap(None, "reserve_pool_size")?.to_string()),
        Some(global_server_lifetime.to_string()),
        Some("statement".to_owned()),
        None,
        Some(
            config
                .effective_cap(None, "max_db_connections")?
                .to_string(),
        ),
        Some("0".to_owned()),
        Some(admin_max_client_connections.to_string()),
        Some(admin_current_client_connections.to_string()),
        Some("0".to_owned()),
        Some("0".to_owned()),
        None,
    ]);
    for name in databases {
        let route = config.route(&name, "")?;
        let settings = config
            .databases
            .get(&name)
            .or_else(|| config.databases.get("*"));
        let (max_clients, _) = config.client_limits(&name, "")?;
        let configured_server_lifetime = crate::txn_config::duration_option(
            &route.options,
            "server_lifetime",
            Duration::from_secs(3600),
        )?;
        let server_lifetime = if configured_server_lifetime.is_zero() {
            global_server_lifetime
        } else {
            configured_server_lifetime.as_secs()
        };
        let servers = rt.control.backend_connections_for_database(&name);
        let clients = admissions.databases.get(&name).copied().unwrap_or_default();
        table.push_nullable(vec![
            Some(name.clone()),
            Some(route.host.clone()),
            Some(route.port.to_string()),
            Some(route.database.clone()),
            settings.and_then(|settings| settings.get("user")).cloned(),
            Some(route.pool_size.to_string()),
            Some(route.limits.min_pool_size.to_string()),
            Some(route.limits.reserve_pool_size.to_string()),
            Some(server_lifetime.to_string()),
            Some(route.pool_mode().to_owned()),
            load_balance_column(&route),
            Some(route.limits.max_db_connections.to_string()),
            Some(servers.to_string()),
            Some(max_clients.to_string()),
            Some(clients.to_string()),
            Some(u8::from(gate.is_paused(&name)).to_string()),
            Some(u8::from(gate.disabled.contains(&name)).to_string()),
            route.options.get("target_session_attrs").cloned(),
        ]);
    }
    Ok(table)
}

fn user_table(rt: &Runtime) -> io::Result<Table> {
    let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
    let admissions = rt.control.client_admission_counts();
    let pool_users = rt
        .registry
        .keys()
        .into_iter()
        .map(|(_, user)| user)
        .collect::<Vec<_>>();
    let registry = rt.control.shared.registry();
    let mut users: BTreeSet<String> = config.users.keys().cloned().collect();
    users.insert(ADMIN_USER.to_owned());
    users.extend(pool_users);
    users.extend(admissions.users.keys().cloned());
    users.extend(
        config
            .databases
            .values()
            .filter_map(|settings| settings.get("user").cloned()),
    );
    for setting in ["admin_users", "stats_users"] {
        if let Some(value) = config.options.get(setting) {
            users.extend(
                value
                    .split(',')
                    .map(str::trim)
                    .filter(|user| !user.is_empty())
                    .map(str::to_owned),
            );
        }
    }
    for client in registry.clients.values() {
        users.insert(client.info.user.clone());
    }
    for server in registry.servers.values() {
        users.insert(server.info.user.clone());
    }
    drop(registry);

    let mut table = Table::new(USER_COLUMNS);
    for user in users {
        let settings = config.users.get(&user);
        let max_user_connections =
            config.effective_cap(config.users.get(&user), "max_user_connections")?;
        let (_, max_user_client_connections) = config.client_limits("", &user)?;
        table.push_nullable(vec![
            Some(user.clone()),
            Some(
                settings
                    .and_then(|settings| settings.get("pool_size"))
                    .cloned()
                    .unwrap_or_default(),
            ),
            Some(
                settings
                    .and_then(|settings| settings.get("reserve_pool_size"))
                    .cloned()
                    .unwrap_or_default(),
            ),
            settings
                .and_then(|settings| settings.get("pool_mode"))
                .cloned(),
            Some(max_user_connections.to_string()),
            Some(rt.control.backend_connections_for_user(&user).to_string()),
            Some(max_user_client_connections.to_string()),
            Some(
                admissions
                    .users
                    .get(&user)
                    .copied()
                    .unwrap_or_default()
                    .to_string(),
            ),
        ]);
    }
    Ok(table)
}

fn load_balance_column(route: &crate::txn_config::Route) -> Option<String> {
    if route.hosts.len() > 1 {
        route.options.get("load_balance_hosts").cloned()
    } else {
        None
    }
}

#[derive(Default)]
struct PoolCounts {
    clients: usize,
    waiting: usize,
    active: usize,
    idle: usize,
    login: usize,
    longest_wait: Duration,
}

fn pool_table(rt: &Runtime) -> io::Result<Table> {
    let config = rt.config.read().unwrap_or_else(PoisonError::into_inner);
    let mut pools: BTreeMap<_, _> = rt
        .registry
        .keys()
        .into_iter()
        .map(|key| (key, PoolCounts::default()))
        .collect();
    let registry = rt.control.shared.registry();
    for client in registry.clients.values() {
        let db = &client.info.database;
        let user = &client.info.pool_user;
        if let Some(counts) = pools.get_mut(&(db.clone(), user.clone())) {
            if let Some(since) = client.waiting_since {
                counts.waiting += 1;
                counts.longest_wait = counts.longest_wait.max(since.elapsed());
            } else {
                counts.clients += 1;
            }
        }
    }
    for server in registry.servers.values() {
        let key = (server.info.database.clone(), server.info.user.clone());
        if let Some(counts) = pools.get_mut(&key) {
            match server.state {
                ServerState::Active => counts.active += 1,
                ServerState::Idle => counts.idle += 1,
                ServerState::Login => counts.login += 1,
            }
        }
    }
    drop(registry);
    let mut table = Table::new(POOL_COLUMNS);
    for ((database, user), counts) in pools {
        let route = config.route(&database, &user)?;
        table.push_nullable(vec![
            Some(database),
            Some(user),
            Some(counts.clients.to_string()),
            Some(counts.waiting.to_string()),
            Some(counts.active.to_string()),
            Some(counts.idle.to_string()),
            Some(counts.login.to_string()),
            Some(counts.longest_wait.as_secs().to_string()),
            Some(counts.longest_wait.subsec_micros().to_string()),
            Some(route.pool_mode().to_owned()),
            load_balance_column(&route),
            route.options.get("target_session_attrs").cloned(),
        ]);
    }
    Ok(table)
}

/// Validates the value, then updates configuration and its TLS snapshot
/// together. Reconcile pools after a change so later checkouts use the new
/// effective settings.
fn set_setting(rt: &Runtime, key: &str, value: &str) -> Result<(), CommandError> {
    let name = key;
    if crate::txn_config::NO_RELOAD_SETTINGS.contains(&name) {
        return Err(CommandError::new(format!("{name} requires a restart")));
    }
    let value = if let Some(result) = crate::txn_config::normalize_limit_setting(name, value) {
        result.map_err(|error| CommandError::new(error.to_string()))?
    } else {
        let Some((_, check)) = SETTINGS.iter().find(|(name, _)| *name == key) else {
            return Err(CommandError::new(format!("unsupported setting: {key}")));
        };
        check(value).map_err(CommandError::new)?
    };
    let mut config = rt.config.write().unwrap_or_else(PoisonError::into_inner);
    if name == "auth_type" {
        config
            .validate_auth_method(Some(&value))
            .map_err(|error| CommandError::new(error.to_string()))?;
    }
    let value = if is_server_tls_path(name) {
        resolve_set_path(&config.config_path, &value)?
    } else {
        value
    };
    let mut options = config.options.clone();
    options.insert(name.to_owned(), value);
    let server_tls = if is_server_tls_setting(name) {
        crate::txn_tls::ServerTlsConfig::load(&options)
            .map_err(|error| CommandError::new(format!("invalid {name}: {error}")))?
    } else {
        Arc::clone(&config.server_tls)
    };
    config.options = options;
    config.server_tls = server_tls;
    drop(config);
    if name == "tcp_defer_accept" {
        rt.apply_tcp_listener_options();
    }
    rt.reconcile_pools();
    Ok(())
}

fn is_server_tls_setting(name: &str) -> bool {
    matches!(
        name,
        "server_tls_sslmode"
            | "server_tls_ca_file"
            | "server_tls_cert_file"
            | "server_tls_key_file"
    )
}

fn is_server_tls_path(name: &str) -> bool {
    matches!(
        name,
        "server_tls_ca_file" | "server_tls_cert_file" | "server_tls_key_file"
    )
}

fn resolve_set_path(config_path: &Path, value: &str) -> Result<String, CommandError> {
    if value.is_empty() || value == "<empty>" {
        return Ok(value.to_owned());
    }
    let path = Path::new(value);
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        config_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(path)
    };
    resolved
        .into_os_string()
        .into_string()
        .map_err(|_| CommandError::new("TLS file path is not valid UTF-8"))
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

/// Accepts configured or realized wildcard databases, but never the admin database.
fn check_database(rt: &Runtime, verb: &str, database: &str) -> Result<(), CommandError> {
    if database == ADMIN_DATABASE {
        return Err(CommandError::new(format!(
            "cannot {verb} admin db: {database}"
        )));
    }
    let configured = rt
        .config
        .read()
        .unwrap_or_else(PoisonError::into_inner)
        .databases
        .contains_key(database);
    let realized_auto = rt
        .registry
        .auto_database_names()
        .iter()
        .any(|name| name == database);
    let known = configured || realized_auto;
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

fn check_boolean(value: &str) -> Result<String, String> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "on" => Ok("1".to_owned()),
        "0" | "no" | "false" | "off" => Ok("0".to_owned()),
        _ => Err(format!("invalid boolean value: {value}")),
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
    if ["trust", "plain", "md5", "scram-sha-256", "hba"]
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
    if value.eq_ignore_ascii_case("disable") {
        Ok("disable".to_owned())
    } else {
        Err("client-facing TLS is not supported".to_owned())
    }
}

fn check_server_tls_sslmode(value: &str) -> Result<String, String> {
    crate::txn_config::validate_tls_sslmode("server_tls_sslmode", value)
}

fn check_load_balance_hosts(value: &str) -> Result<String, String> {
    crate::txn_config::validate_load_balance_hosts(value)
}

fn check_target_session_attrs(value: &str) -> Result<String, String> {
    crate::txn_config::validate_target_session_attrs(value)
}

#[derive(Debug, Eq, PartialEq)]
enum Command {
    Show(String),
    Set { key: String, value: String },
    Pause(Option<String>),
    Resume(Option<String>),
    Shutdown(ShutdownMode),
    Reconnect(Option<String>),
    Disable(Option<String>),
    Enable(Option<String>),
    Kill(Option<String>),
    KillClient(Option<String>),
    WaitClose(Option<String>),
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
        ("disable", []) => Command::Disable(None),
        ("disable", [database]) => {
            Command::Disable(Some(database.value().ok_or_else(invalid)?.to_owned()))
        }
        ("enable", []) => Command::Enable(None),
        ("enable", [database]) => {
            Command::Enable(Some(database.value().ok_or_else(invalid)?.to_owned()))
        }
        ("kill", []) => Command::Kill(None),
        ("kill", [database]) => {
            Command::Kill(Some(database.value().ok_or_else(invalid)?.to_owned()))
        }
        ("kill_client", []) => Command::KillClient(None),
        ("kill_client", [client_id]) => {
            Command::KillClient(Some(client_id.value().ok_or_else(invalid)?.to_owned()))
        }
        ("wait_close", []) => Command::WaitClose(None),
        ("wait_close", [database]) => {
            Command::WaitClose(Some(database.value().ok_or_else(invalid)?.to_owned()))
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
    rows: Vec<Vec<Option<String>>>,
}

impl Table {
    fn new(columns: &'static [(&'static str, Kind)]) -> Self {
        Self {
            columns,
            rows: Vec::new(),
        }
    }

    fn push(&mut self, row: Vec<String>) {
        self.push_nullable(row.into_iter().map(Some).collect());
    }

    fn push_nullable(&mut self, row: Vec<Option<String>>) {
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
                if let Some(value) = value {
                    body.extend_from_slice(&(value.len() as i32).to_be_bytes());
                    body.extend_from_slice(value.as_bytes());
                } else {
                    body.extend_from_slice(&(-1i32).to_be_bytes());
                }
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
            pool_user: "alice".to_owned(),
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
            close_needed: Arc::new(AtomicBool::new(false)),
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
            Command::Kill(Some("p0".to_owned()))
        );
        assert_eq!(
            parse_command("DISABLE p0").unwrap(),
            Command::Disable(Some("p0".to_owned()))
        );
        assert_eq!(
            parse_command("ENABLE p0").unwrap(),
            Command::Enable(Some("p0".to_owned()))
        );
        assert_eq!(
            parse_command("KILL_CLIENT 42").unwrap(),
            Command::KillClient(Some("42".to_owned()))
        );
        assert_eq!(
            parse_command("WAIT_CLOSE p0").unwrap(),
            Command::WaitClose(Some("p0".to_owned()))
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
    fn parses_database_control_commands_as_implemented_commands() {
        for query in [
            "DISABLE p0",
            "ENABLE p0",
            "KILL",
            "KILL p0",
            "KILL_CLIENT 42",
            "WAIT_CLOSE",
            "WAIT_CLOSE p0",
        ] {
            assert!(
                !matches!(parse_command(query), Ok(Command::Unsupported(_))),
                "treated implemented command as unsupported: {query}"
            );
        }
    }

    #[test]
    fn setting_values_are_validated() {
        assert_eq!(check_pool_mode("Transaction").unwrap(), "transaction");
        assert!(check_pool_mode("session").is_err());
        assert_eq!(check_count("0").unwrap(), "0");
        assert!(check_count("-1").is_err());
        assert_eq!(check_boolean("yes").unwrap(), "1");
        assert_eq!(check_boolean("OFF").unwrap(), "0");
        assert_eq!(
            check_load_balance_hosts("ROUND-ROBIN").unwrap(),
            "round-robin"
        );
        assert_eq!(
            check_target_session_attrs("Read-Only").unwrap(),
            "read-only"
        );
        assert_eq!(
            check_server_tls_sslmode("VERIFY-FULL").unwrap(),
            "verify-full"
        );
        assert!(check_client_tls_sslmode("require").is_err());
    }

    #[test]
    fn admin_set_updates_transaction_timeout_settings() {
        let dir = std::env::temp_dir().join(format!(
            "pgbrouncer-state-set-timeouts-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.ini");
        std::fs::write(
            &config_path,
            "[pgbouncer]\n[databases]\napp = host=127.0.0.1\n",
        )
        .unwrap();
        let runtime = Runtime::new(crate::txn_config::TxnConfig::load(&config_path).unwrap());

        set_setting(&runtime, "client_login_timeout", "0.125").unwrap();
        set_setting(&runtime, "server_login_retry", "0.25").unwrap();
        set_setting(&runtime, "max_client_conn", "8").unwrap();
        let config = runtime
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner);

        assert_eq!(
            config.client_login_timeout().unwrap(),
            Duration::from_millis(125)
        );
        assert_eq!(config.max_client_conn().unwrap(), 8);
        assert_eq!(
            config.route("app", "alice").unwrap().server_login_retry,
            Duration::from_millis(250)
        );
        drop(config);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn admin_set_keeps_tls_options_and_snapshot_atomic_on_invalid_material() {
        let dir =
            std::env::temp_dir().join(format!("pgbrouncer-state-set-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let config_path = dir.join("config.ini");
        std::fs::write(
            &config_path,
            "[pgbouncer]\n[databases]\napp = host=127.0.0.1\n",
        )
        .unwrap();
        std::fs::write(dir.join("bad-ca.pem"), "not a certificate\n").unwrap();
        let runtime = Runtime::new(crate::txn_config::TxnConfig::load(&config_path).unwrap());

        set_setting(&runtime, "server_tls_sslmode", "VERIFY-FULL").unwrap();
        let before = runtime
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .server_tls
            .fingerprint();
        assert!(set_setting(&runtime, "server_tls_ca_file", "bad-ca.pem").is_err());

        let config = runtime
            .config
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        assert!(!config.options.contains_key("server_tls_ca_file"));
        assert_eq!(config.server_tls.fingerprint(), before);
        assert_eq!(
            config.server_tls.mode(),
            crate::txn_tls::SslMode::VerifyFull
        );
        drop(config);
        let _ = std::fs::remove_dir_all(&dir);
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
        control.record_assignment("p3x", "alice", Duration::from_micros(250));
        control.record_transaction("p3x", "alice", Duration::from_micros(100));
        control.record_query("p3x", "alice", Duration::from_micros(40));
        control.record_prepared("p3x", "alice", PreparedEvent::ClientParse);
        control.record_prepared("p3x", "alice", PreparedEvent::Bind);
        control.record_prepared("p3x", "alice", PreparedEvent::Bind);

        let registry = control.shared.registry();
        let stats = &registry.stats[&(String::from("p3x"), String::from("alice"))];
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
    fn stats_totals_sum_live_pool_contributions_and_forget_one_pool() {
        let control = Control::new();
        control.record_query("app", "alice", Duration::from_micros(40));
        control.record_query("app", "bob", Duration::from_micros(60));

        let totals = control.stats_totals_table();
        assert_eq!(totals.rows[0][3].as_deref(), Some("2"));

        control.forget_pool_stats("app", "alice");

        let totals = control.stats_totals_table();
        assert_eq!(totals.rows[0][3].as_deref(), Some("1"));
    }

    #[test]
    fn client_disconnect_does_not_forget_pool_statistics() {
        let control = Control::new();
        let client = control.register_client(client_info("app"));
        drop(client);

        let registry = control.shared.registry();
        assert_eq!(
            registry.stats[&(String::from("app"), String::from("alice"))].client_logins,
            1
        );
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

    #[test]
    fn pending_client_counts_login_once_when_welcome_completes() {
        let control = Control::new();
        let client = control.register_pending_client(client_info("p0"));
        assert_eq!(
            control.shared.registry().clients[&client.id()].state,
            ClientState::Waiting
        );
        assert!(
            !control
                .shared
                .registry()
                .stats
                .contains_key(&(String::from("p0"), String::from("alice")))
        );

        client.mark_login_complete();
        client.mark_login_complete();

        let registry = control.shared.registry();
        assert_eq!(registry.clients[&client.id()].state, ClientState::Idle);
        assert_eq!(
            registry.stats[&(String::from("p0"), String::from("alice"))].client_logins,
            1
        );
    }

    #[tokio::test]
    async fn kill_signals_pending_login_without_counting_a_client_login() {
        let control = Control::new();
        let mut client = control.register_pending_client(client_info("p0"));
        let id = client.id();

        assert_eq!(control.kill_clients(Some("p0")), vec![id]);
        timeout(Duration::from_secs(1), client.cancelled())
            .await
            .expect("KILL should signal a pending login");
        drop(client);

        let registry = control.shared.registry();
        assert!(!registry.clients.contains_key(&id));
        assert!(
            !registry
                .stats
                .contains_key(&(String::from("p0"), String::from("alice")))
        );
    }

    #[tokio::test]
    async fn paused_database_blocks_checkout_until_resumed() {
        let control = Control::new();
        control.begin_pause(Some("p3x")).unwrap();
        assert!(
            timeout(Duration::from_millis(50), control.wait_gate("p3x"))
                .await
                .is_err()
        );
        assert!(control.wait_gate("p0").await.is_ok());

        control.resume(Some("p3x")).unwrap();
        timeout(Duration::from_secs(1), control.wait_gate("p3x"))
            .await
            .expect("resumed database should admit checkout")
            .unwrap();
    }

    #[tokio::test]
    async fn killed_client_is_signalled_and_removed_from_the_target_snapshot() {
        let control = Control::new();
        let _admin = control.register_client(client_info(ADMIN_DATABASE));
        let mut client = control.register_client(client_info("p0"));
        let id = client.id();
        let victims = control.kill_clients(None);

        assert_eq!(victims, vec![id]);
        timeout(Duration::from_secs(1), client.cancelled())
            .await
            .expect("KILL should signal the selected client");
        drop(client);
        control.wait_clients_removed(&victims).await;
        assert!(!control.kill_client(id));
    }

    #[test]
    fn client_admission_is_limited_until_the_guard_drops() {
        let control = Control::new();
        let first = control.try_admit_client(1).expect("first slot should fit");
        assert!(control.try_admit_client(1).is_none());
        drop(first);
        assert!(control.try_admit_client(1).is_some());
    }

    #[test]
    fn database_disable_only_changes_new_login_admission() {
        let control = Control::new();
        assert!(!control.database_disabled("p0"));
        control.disable_database("p0");
        assert!(control.database_disabled("p0"));
        control.enable_database("p0");
        assert!(!control.database_disabled("p0"));
    }

    #[tokio::test]
    async fn kill_cannot_start_during_a_global_pause() {
        let control = Control::new();
        control.begin_pause(None).unwrap();
        assert_eq!(
            control.begin_kill(Some("p0")),
            Err("already paused".to_owned())
        );
        control.resume(None).unwrap();
        control.begin_kill(Some("p0")).unwrap();
        assert!(
            timeout(Duration::from_millis(50), control.wait_gate("p0"))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn killed_database_waits_for_resume_before_new_checkout() {
        let control = Control::new();
        control.begin_kill(Some("p0")).unwrap();
        let waiting_control = control.clone();
        let waiting = tokio::spawn(async move { waiting_control.wait_gate("p0").await });

        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        control.resume(Some("p0")).unwrap();
        timeout(Duration::from_secs(1), waiting)
            .await
            .expect("RESUME should wake the checkout")
            .expect("checkout wait should finish cleanly")
            .expect("RESUME should allow checkout");
    }

    #[test]
    fn kill_all_pauses_each_database_until_each_resume() {
        let control = Control::new();
        control
            .begin_kill_all(&["p0".to_owned(), "p1".to_owned()])
            .unwrap();

        assert!(control.gate().is_paused("p0"));
        assert!(control.gate().is_paused("p1"));
        assert!(!control.gate().paused_all);
        assert_eq!(control.resume(None), Err("pooler is not paused".to_owned()));
        control.resume(Some("p0")).unwrap();
        assert!(!control.gate().is_paused("p0"));
        assert!(control.gate().is_paused("p1"));
    }

    #[test]
    fn show_servers_reports_postgres_backend_pid() {
        let control = Control::new();
        let server = control.register_server(server_info("p0"));
        server.set_remote_pid(4123);

        let table = control.server_table();
        assert_eq!(table.rows[0][16].as_deref(), Some("4123"));
    }

    #[test]
    fn cancel_keys_use_atomic_registration_and_pointer_checked_removal() {
        let control = Control::new();
        let key = CancelKey {
            process_id: 10,
            secret_key: 20,
        };
        let binding = Arc::new(CancelBinding::new());
        let other = Arc::new(CancelBinding::new());

        assert!(control.register_cancel_key(key, Arc::clone(&binding)));
        assert!(!control.register_cancel_key(key, Arc::clone(&other)));
        assert!(Arc::ptr_eq(
            &control.lookup_cancel_key(key).unwrap(),
            &binding
        ));

        control.unregister_cancel_key(key, &other);
        assert!(control.lookup_cancel_key(key).is_some());
        control.unregister_cancel_key(key, &binding);
        assert!(control.lookup_cancel_key(key).is_none());
    }

    #[tokio::test]
    async fn wait_close_tracks_only_server_slots_marked_before_the_wait() {
        let control = Control::new();
        let mut old_info = server_info("p0");
        let old_generation = Arc::new(AtomicBool::new(false));
        old_info.close_needed = Arc::clone(&old_generation);
        let old = control.register_server(old_info);
        old_generation.store(true, Ordering::Relaxed);
        let _new = control.register_server(server_info("p0"));
        let waiting_control = control.clone();
        let waiting = tokio::spawn(async move { waiting_control.wait_close(Some("p0")).await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());
        drop(old);

        timeout(Duration::from_secs(1), waiting)
            .await
            .expect("new server slots must not extend WAIT_CLOSE")
            .expect("WAIT_CLOSE task should finish cleanly");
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
    async fn shutdown_complete_observes_escalation_to_immediate() {
        let control = Control::new();
        let _client = control.register_client(client_info("p0"));
        control.begin_shutdown(ShutdownMode::WaitForClients);

        let waiting_control = control.clone();
        let waiting = tokio::spawn(async move { waiting_control.shutdown_complete().await });
        tokio::task::yield_now().await;
        control.begin_shutdown(ShutdownMode::Immediate);

        assert_eq!(
            timeout(Duration::from_secs(1), waiting)
                .await
                .expect("Immediate escalation should wake shutdown wait")
                .unwrap(),
            ShutdownMode::Immediate
        );
    }

    #[tokio::test]
    async fn wait_for_clients_allows_existing_checkout_until_shutdown_escalates() {
        let control = Control::new();
        control.begin_shutdown(ShutdownMode::WaitForClients);
        let waiting_control = control.clone();
        let waiting = tokio::spawn(async move { waiting_control.shutdown_refuses_work().await });
        tokio::task::yield_now().await;
        assert!(!waiting.is_finished());

        control.begin_shutdown(ShutdownMode::WaitForServers);
        assert_eq!(
            timeout(Duration::from_secs(1), waiting)
                .await
                .expect("shutdown refusal should wake checkout")
                .expect("shutdown future should complete cleanly"),
            ShutdownMode::WaitForServers
        );
    }

    #[tokio::test]
    async fn pause_waits_for_all_server_slots_of_that_database_only() {
        let control = Control::new();
        let busy = control.register_server(server_info("p0"));
        let _other = control.register_server(server_info("p1"));
        busy.set_state(ServerState::Active);
        let waiting_control = control.clone();
        let waiting = tokio::spawn(async move {
            waiting_control.wait_servers_closed(Some("p0")).await;
        });

        tokio::task::yield_now().await;
        assert!(
            !waiting.is_finished(),
            "p0 server slot should keep PAUSE waiting"
        );
        drop(busy);
        timeout(Duration::from_secs(1), waiting)
            .await
            .expect("p0 server closure should finish PAUSE")
            .expect("PAUSE wait should finish cleanly");
        assert!(
            control
                .shared
                .registry()
                .servers
                .values()
                .any(|server| server.info.database == "p1")
        );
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
