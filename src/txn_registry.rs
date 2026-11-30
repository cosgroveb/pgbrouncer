//! Registry of transaction pools keyed by database and backend user.

use std::collections::HashMap;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::txn_config::{Level, Route, TxnConfig, log};
use crate::txn_pool::Pool;
use crate::txn_state::Control;

type PoolKey = (String, String);

/// Owns the current pools. Clients can keep an old `Arc<Pool>` while an active
/// transaction finishes, but a retired pool cannot accept another checkout.
pub struct PoolRegistry {
    pools: Mutex<HashMap<PoolKey, Arc<Pool>>>,
}

impl PoolRegistry {
    pub fn new() -> Self {
        Self {
            pools: Mutex::new(HashMap::new()),
        }
    }

    /// Returns the pool for this route, replacing it when an effective setting
    /// other than pool capacity changes.
    pub fn get_or_create(&self, route: &Route, control: Control) -> io::Result<Arc<Pool>> {
        let key = (route.name.clone(), route.user.clone());
        let mut pools = self.pools();
        if let Some(pool) = pools.get(&key)
            && !pool.is_retired()
            && pool.route_matches(route)
        {
            pool.reconfigure(route);
            return Ok(pool.clone());
        }

        if let Some(pool) = pools.remove(&key) {
            pool.retire();
            log(
                Level::Log,
                format!(
                    "{}: database configuration changed; retiring servers",
                    route.name
                ),
            );
        }
        let pool = Arc::new(Pool::new(route.clone(), control)?);
        pools.insert(key, pool.clone());
        Ok(pool)
    }

    /// Reconciles registered routes after SET, RELOAD, or SIGHUP. It removes
    /// changed and missing pools so new checkouts use current credentials and
    /// connection settings. Active transactions keep the old pool until their
    /// backend is released.
    pub fn reconcile(&self, config: &TxnConfig) {
        let mut pools = self.pools();
        let keys: Vec<PoolKey> = pools.keys().cloned().collect();
        for key in keys {
            let Some(pool) = pools.get(&key).cloned() else {
                continue;
            };
            match config.route(&key.0, &key.1) {
                Ok(route) if pool.route_matches(&route) => pool.reconfigure(&route),
                _ => {
                    pools.remove(&key);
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
        let mut keys: Vec<_> = self.pools().keys().cloned().collect();
        keys.sort_unstable();
        keys
    }

    fn for_each_pool(&self, database: Option<&str>, action: fn(&Pool)) {
        for ((name, _), pool) in self.pools().iter() {
            if database.is_none_or(|database| database == name) {
                action(pool);
            }
        }
    }

    fn pools(&self) -> MutexGuard<'_, HashMap<PoolKey, Arc<Pool>>> {
        self.pools.lock().unwrap_or_else(PoisonError::into_inner)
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
    fn capacity_changes_keep_the_pool_and_existing_backends() {
        let registry = PoolRegistry::new();
        let control = Control::new();
        let first = registry
            .get_or_create(&route(Some("old"), 1), control.clone())
            .unwrap();

        let mut resized_route = route(Some("old"), 3);
        resized_route.server_login_retry = std::time::Duration::from_millis(250);
        let resized = registry.get_or_create(&resized_route, control).unwrap();

        assert!(Arc::ptr_eq(&first, &resized));
        assert!(!first.is_retired());
    }

    #[test]
    fn changed_backend_credentials_retire_the_old_pool() {
        let registry = PoolRegistry::new();
        let control = Control::new();
        let old_route = route(Some("old"), 1);
        let old = registry.get_or_create(&old_route, control.clone()).unwrap();

        let new_route = route(Some("new"), 1);
        let new = registry.get_or_create(&new_route, control).unwrap();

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
            .get_or_create(&route(Some("old"), 1), Control::new())
            .unwrap();

        registry.reconnect(Some("app"));

        assert!(!pool.is_retired());
    }
}
