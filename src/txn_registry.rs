//! Registry of transaction pools keyed by database and backend user.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::txn_config::duration_option;
use crate::txn_config::{Level, Route, TxnConfig, log};
use crate::txn_dns::DnsCache;
use crate::txn_pool::Pool;
use crate::txn_startup::Login;
use crate::txn_state::Control;

type PoolKey = (String, String);

struct PoolEntry {
    pool: Arc<Pool>,
    last_active: Instant,
}

#[derive(Default)]
struct RegistryState {
    pools: HashMap<PoolKey, PoolEntry>,
    auto_databases: HashMap<String, Instant>,
}

/// Owns the current pools. Clients can keep an old `Arc<Pool>` while an active
/// transaction finishes, but a retired pool cannot accept another checkout.
pub struct PoolRegistry {
    state: Mutex<RegistryState>,
    dns: Arc<DnsCache>,
}

impl PoolRegistry {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(RegistryState::default()),
            dns: Arc::new(DnsCache::default()),
        }
    }

    /// Returns the pool for this route, replacing it when an effective setting
    /// other than pool capacity changes.
    pub fn get_or_create(
        &self,
        route: &Route,
        auto_database: bool,
        control: Control,
    ) -> io::Result<Arc<Pool>> {
        let key = (route.name.clone(), route.user.clone());
        let mut state = self.state();
        let now = Instant::now();
        if auto_database {
            state.auto_databases.insert(route.name.clone(), now);
        } else {
            state.auto_databases.remove(&route.name);
        }
        if let Some(entry) = state.pools.get_mut(&key)
            && !entry.pool.is_retired()
            && entry.pool.route_matches(route)
        {
            entry.pool.reconfigure(route);
            entry.last_active = now;
            return Ok(entry.pool.clone());
        }

        if let Some(entry) = state.pools.remove(&key) {
            entry.pool.retire();
            log(
                Level::Log,
                format!(
                    "{}: database configuration changed; retiring servers",
                    route.name
                ),
            );
        }
        let pool = Arc::new(Pool::new_with_dns(
            route.clone(),
            control.clone(),
            Arc::clone(&self.dns),
        )?);
        control.register_pool(Arc::downgrade(&pool));
        state.pools.insert(
            key,
            PoolEntry {
                pool: pool.clone(),
                last_active: now,
            },
        );
        Ok(pool)
    }

    /// Reconciles registered routes after SET, RELOAD, or SIGHUP. It removes
    /// changed and missing pools so new checkouts use current credentials and
    /// connection settings. Active transactions keep the old pool until their
    /// backend is released.
    pub fn reconcile(&self, config: &TxnConfig, control: &Control) {
        let mut state = self.state();
        let keys: Vec<PoolKey> = state.pools.keys().cloned().collect();
        for key in keys {
            let Some(pool) = state.pools.get(&key).map(|entry| Arc::clone(&entry.pool)) else {
                continue;
            };
            match config.route(&key.0, &key.1) {
                Ok(route) if pool.route_matches(&route) => pool.reconfigure(&route),
                _ => {
                    state.pools.remove(&key);
                    pool.retire();
                    log(
                        Level::Log,
                        format!(
                            "{}: database configuration changed; retiring servers",
                            key.0
                        ),
                    );
                }
            }
        }

        let stale_auto_databases: Vec<_> = state
            .auto_databases
            .keys()
            .filter(|database| !config.is_auto_database(database))
            .cloned()
            .collect();
        for database in stale_auto_databases {
            state.auto_databases.remove(&database);
            if !config.databases.contains_key(&database) {
                control.forget_auto_database(&database);
            }
        }
    }

    /// Reaps idle pools and wildcard-created databases according to the
    /// configured retention periods. A database timeout removes every pool
    /// and all statistics for that realized name.
    pub fn maintain(&self, config: &TxnConfig, control: &Control) -> io::Result<()> {
        let pool_timeout = duration_option(&config.options, "pool_idle_timeout", Duration::ZERO)?;
        let auto_database_timeout = duration_option(
            &config.options,
            "autodb_idle_timeout",
            Duration::from_secs(3600),
        )?;
        let now = Instant::now();
        let mut state = self.state();
        if !pool_timeout.is_zero() {
            let keys: Vec<_> = state.pools.keys().cloned().collect();
            for key in keys {
                let Some(entry) = state.pools.get_mut(&key) else {
                    continue;
                };
                if entry.pool.keeps_min_pool_size() {
                    continue;
                }
                if control.has_clients_for_pool(&key.0, &key.1)
                    || control.has_connected_servers_for_pool(&key.0, &key.1)
                {
                    entry.last_active = now;
                    continue;
                }
                if now.saturating_duration_since(entry.last_active) > pool_timeout {
                    let entry = state.pools.remove(&key).expect("pool entry was checked");
                    entry.pool.retire();
                    control.forget_pool_stats(&key.0, &key.1);
                    log(
                        Level::Log,
                        format!(
                            "cleaning up idle pool for user {} on db {} because: pool idle timeout",
                            key.1, key.0
                        ),
                    );
                }
            }
        }

        if !auto_database_timeout.is_zero() {
            let names: Vec<_> = state.auto_databases.keys().cloned().collect();
            for database in names {
                let Some(last_active) = state.auto_databases.get_mut(&database) else {
                    continue;
                };
                if control.has_clients_for_database(&database)
                    || control.has_servers_for_database(&database)
                {
                    *last_active = now;
                    continue;
                }
                if control.database_paused(&database) {
                    continue;
                }
                if now.saturating_duration_since(*last_active) > auto_database_timeout {
                    state.auto_databases.remove(&database);
                    let keys: Vec<_> = state
                        .pools
                        .keys()
                        .filter(|(name, _)| name == &database)
                        .cloned()
                        .collect();
                    for key in keys {
                        if let Some(entry) = state.pools.remove(&key) {
                            entry.pool.retire();
                        }
                    }
                    control.forget_auto_database(&database);
                    log(
                        Level::Log,
                        format!(
                            "cleaning up idle auto-database {} because: autodb idle timeout",
                            database
                        ),
                    );
                }
            }
        }

        for entry in state.pools.values() {
            let route = entry.pool.route_snapshot();
            if route.limits.min_pool_size == 0 {
                continue;
            }
            if route.limits.forced_user {
                entry
                    .pool
                    .maintain_min_pool_size(Arc::new(Login::for_route(&route)));
            } else if control.has_clients_for_pool(&route.name, &route.user) {
                entry.pool.maintain_min_pool_size_from_saved_login();
            }
        }
        Ok(())
    }

    /// Creates and warms configured forced-user pools before the first client
    /// login. Wildcard databases remain lazy until a client realizes a name.
    pub fn warm_configured_min_pool_sizes(&self, config: &TxnConfig, control: &Control) {
        for database in config.databases.keys().filter(|name| name.as_str() != "*") {
            let route = match config.route(database, "") {
                Ok(route) => route,
                Err(error) => {
                    log(
                        Level::Error,
                        format!("could not resolve forced-user route {database}: {error}"),
                    );
                    continue;
                }
            };
            if !route.limits.forced_user || route.limits.min_pool_size == 0 {
                continue;
            }
            if route.pool_mode() != "transaction" {
                log(
                    Level::Warning,
                    format!(
                        "{}: cannot maintain min_pool_size for unsupported pool_mode {}",
                        route.name,
                        route.pool_mode()
                    ),
                );
                continue;
            }
            match self.get_or_create(&route, false, control.clone()) {
                Ok(pool) => pool.maintain_min_pool_size(Arc::new(Login::for_route(&route))),
                Err(error) => log(
                    Level::Error,
                    format!("could not create forced-user pool {}: {error}", route.name),
                ),
            }
        }
    }

    /// Marks every existing backend obsolete and keeps each pool available for
    /// queued clients and new backend connections.
    pub fn reconnect(&self, database: Option<&str>) {
        self.for_each_pool(database, Pool::reconnect);
    }

    pub fn pause(&self, database: Option<&str>) {
        self.for_each_pool(database, Pool::pause);
    }

    pub fn resume(&self, database: Option<&str>) {
        self.for_each_pool(database, Pool::resume);
    }

    pub fn kill(&self, database: Option<&str>) {
        self.for_each_pool(database, Pool::kill);
    }

    pub fn keys(&self) -> Vec<(String, String)> {
        let mut keys: Vec<_> = self.state().pools.keys().cloned().collect();
        keys.sort_unstable();
        keys
    }

    /// Names of wildcard databases that remain realized, including names with
    /// no current user pools.
    pub fn auto_database_names(&self) -> Vec<String> {
        let mut names: Vec<_> = self.state().auto_databases.keys().cloned().collect();
        names.sort_unstable();
        names
    }

    fn for_each_pool(&self, database: Option<&str>, action: fn(&Pool)) {
        for ((name, _), entry) in self.state().pools.iter() {
            if database.is_none_or(|database| database == name) {
                action(&entry.pool);
            }
        }
    }

    fn state(&self) -> MutexGuard<'_, RegistryState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Default for PoolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn route(password: Option<&str>, pool_size: usize) -> Route {
        Route {
            limits: Default::default(),
            name: "app".to_owned(),
            host: "127.0.0.1".to_owned(),
            database: "appdb".to_owned(),
            user: "appuser".to_owned(),
            password: password.map(str::to_owned),
            port: 5432,
            hosts: vec![crate::txn_config::BackendHost {
                host: "127.0.0.1".to_owned(),
                port: 5432,
            }],
            load_balance_hosts: crate::txn_config::LoadBalanceHosts::RoundRobin,
            target_session_attrs: crate::txn_config::TargetSessionAttrs::Any,
            server_tls: crate::txn_tls::ServerTlsConfig::load(&HashMap::new()).unwrap(),
            pool_size,
            server_login_retry: std::time::Duration::from_secs(15),
            options: HashMap::from([
                ("pool_mode".to_owned(), "transaction".to_owned()),
                ("pool_size".to_owned(), pool_size.to_string()),
            ]),
        }
    }

    #[test]
    fn shared_dns_cache_survives_pool_retirement() {
        let registry = PoolRegistry::new();
        let control = Control::new();
        let pool = registry
            .get_or_create(&route(Some("old"), 1), false, control.clone())
            .unwrap();
        assert_eq!(Arc::strong_count(&registry.dns), 2);

        let empty_config = TxnConfig {
            options: HashMap::new(),
            databases: HashMap::new(),
            users: HashMap::new(),
            config_path: std::path::PathBuf::new(),
            passwords: HashMap::new(),
            auth_hba: Vec::new(),
            server_tls: crate::txn_tls::ServerTlsConfig::load(&HashMap::new()).unwrap(),
        };
        registry.reconcile(&empty_config, &control);
        assert!(pool.is_retired());
        drop(pool);
        assert_eq!(Arc::strong_count(&registry.dns), 1);

        let mut next_route = route(Some("next"), 1);
        next_route.name = "next".to_owned();
        registry.get_or_create(&next_route, false, control).unwrap();
        assert_eq!(Arc::strong_count(&registry.dns), 2);
    }

    #[test]
    fn capacity_changes_keep_the_pool_and_existing_backends() {
        let registry = PoolRegistry::new();
        let control = Control::new();
        let first = registry
            .get_or_create(&route(Some("old"), 1), false, control.clone())
            .unwrap();

        let mut resized_route = route(Some("old"), 3);
        resized_route.server_login_retry = std::time::Duration::from_millis(250);
        let resized = registry
            .get_or_create(&resized_route, false, control)
            .unwrap();

        assert!(Arc::ptr_eq(&first, &resized));
        assert!(!first.is_retired());
    }

    #[test]
    fn changed_backend_credentials_retire_the_old_pool() {
        let registry = PoolRegistry::new();
        let control = Control::new();
        let old_route = route(Some("old"), 1);
        let old = registry
            .get_or_create(&old_route, false, control.clone())
            .unwrap();

        let new_route = route(Some("new"), 1);
        let new = registry.get_or_create(&new_route, false, control).unwrap();

        assert!(old.is_retired());
        assert!(!Arc::ptr_eq(&old, &new));
        let mut cleared = old_route;
        cleared.password = None;
        assert!(old.route_matches(&cleared));
    }

    #[test]
    fn reconnect_keeps_the_pool_available_for_new_connections() {
        let registry = PoolRegistry::new();
        let pool = registry
            .get_or_create(&route(Some("old"), 1), false, Control::new())
            .unwrap();

        registry.reconnect(Some("app"));

        assert!(!pool.is_retired());
    }
}
