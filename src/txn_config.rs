//! Configuration for the transaction runtime.
//!
//! Loads PgBouncer INI files and the explicit transaction-mode TOML form,
//! resolves a client's database and user into a backend route, and owns the
//! process log and the reload path shared by SIGHUP and the admin console.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{self, Display};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;

const MAX_INCLUDE_DEPTH: usize = 10;
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1";
const DEFAULT_LISTEN_PORT: u16 = 6432;
const DEFAULT_UNIX_SOCKET_DIR: &str = "/tmp";
const DEFAULT_UNIX_SOCKET_MODE: u32 = 0o700;
const DEFAULT_POOL_SIZE: usize = 20;
const DEFAULT_POOL_MODE: &str = "transaction";
const DEFAULT_MAX_CLIENT_CONN: usize = 100;
const DEFAULT_BACKEND_HOST: &str = "/tmp";
const DEFAULT_BACKEND_PORT: u16 = 5432;
const DEFAULT_SERVER_LOGIN_RETRY: Duration = Duration::from_secs(15);
const DEFAULT_CLIENT_LOGIN_TIMEOUT: Duration = Duration::from_secs(60);
#[derive(Clone, Copy)]
enum LimitKind {
    Count,
    Seconds,
    Boolean,
    ScramIterations,
}

// File loading, SHOW CONFIG and console SET use the same units and defaults.
const LIMIT_SETTINGS: &[(&str, &str, LimitKind)] = &[
    ("autodb_idle_timeout", "3600", LimitKind::Seconds),
    ("cancel_wait_timeout", "10", LimitKind::Seconds),
    ("client_idle_timeout", "0", LimitKind::Seconds),
    ("client_login_timeout", "60", LimitKind::Seconds),
    ("default_pool_size", "20", LimitKind::Count),
    ("dns_max_ttl", "15", LimitKind::Seconds),
    ("dns_nxdomain_ttl", "15", LimitKind::Seconds),
    ("dns_zone_check_period", "0", LimitKind::Seconds),
    ("idle_transaction_timeout", "0", LimitKind::Seconds),
    ("listen_backlog", "128", LimitKind::Count),
    ("max_client_conn", "100", LimitKind::Count),
    ("max_db_client_connections", "0", LimitKind::Count),
    ("max_db_connections", "0", LimitKind::Count),
    ("max_user_client_connections", "0", LimitKind::Count),
    ("max_user_connections", "0", LimitKind::Count),
    ("min_pool_size", "0", LimitKind::Count),
    ("pool_idle_timeout", "0", LimitKind::Seconds),
    ("query_timeout", "0", LimitKind::Seconds),
    ("query_wait_notify", "5", LimitKind::Count),
    ("query_wait_timeout", "120", LimitKind::Seconds),
    ("reserve_pool_size", "0", LimitKind::Count),
    ("reserve_pool_timeout", "5", LimitKind::Seconds),
    ("scram_iterations", "4096", LimitKind::ScramIterations),
    ("server_check_delay", "30", LimitKind::Seconds),
    ("server_connect_timeout", "15", LimitKind::Seconds),
    ("server_idle_timeout", "600", LimitKind::Seconds),
    ("server_lifetime", "3600", LimitKind::Seconds),
    ("server_login_retry", "15", LimitKind::Seconds),
    (
        "tcp_defer_accept",
        if cfg!(target_os = "linux") { "1" } else { "0" },
        LimitKind::Boolean,
    ),
    ("tcp_keepalive", "1", LimitKind::Boolean),
    ("tcp_keepcnt", "0", LimitKind::Count),
    ("tcp_keepidle", "0", LimitKind::Count),
    ("tcp_keepintvl", "0", LimitKind::Count),
    ("tcp_user_timeout", "0", LimitKind::Count),
    ("transaction_timeout", "0", LimitKind::Seconds),
];
const POOL_MODES: &[&str] = &["session", "transaction", "statement"];
const PATH_SETTINGS: &[&str] = &[
    "logfile",
    "pidfile",
    "auth_file",
    "auth_hba_file",
    "unix_socket_dir",
    "server_tls_ca_file",
    "server_tls_cert_file",
    "server_tls_key_file",
];
const CONNECTION_SETTINGS: &[&str] = &["host", "port", "dbname", "user", "password"];
const UNSUPPORTED_CLIENT_TLS_SETTINGS: &[&str] = &[
    "client_tls_ca_file",
    "client_tls_cert_file",
    "client_tls_ciphers",
    "client_tls_dheparams",
    "client_tls_ecdhcurve",
    "client_tls_key_file",
    "client_tls13_ciphers",
];
const POOL_SETTINGS: &[&str] = &[
    "application_name",
    "client_encoding",
    "connect_query",
    "datestyle",
    "ignore_startup_parameters",
    "load_balance_hosts",
    "pool_mode",
    "server_check_query",
    "server_reset_query",
    "server_reset_query_always",
    "server_tls13_ciphers",
    "server_tls_ca_file",
    "server_tls_cert_file",
    "server_tls_ciphers",
    "server_tls_key_file",
    "server_tls_protocols",
    "server_tls_sslmode",
    "target_session_attrs",
    "timezone",
    "track_extra_parameters",
];
const REDACTED: &str = "<redacted>";

/// `[pgbouncer]` settings accepted by PgBouncer 1.26.1.
const GLOBAL_SETTINGS: &[&str] = &[
    "admin_users",
    "application_name_add_host",
    "auth_dbname",
    "auth_file",
    "auth_hba_file",
    "auth_ident_file",
    "auth_ldap_options",
    "auth_query",
    "auth_type",
    "auth_user",
    "autodb_idle_timeout",
    "cancel_wait_timeout",
    "client_idle_timeout",
    "client_login_timeout",
    "client_tls13_ciphers",
    "client_tls_ca_file",
    "client_tls_cert_file",
    "client_tls_ciphers",
    "client_tls_dheparams",
    "client_tls_ecdhcurve",
    "client_tls_key_file",
    "client_tls_protocols",
    "client_tls_sslmode",
    "conffile",
    "default_pool_size",
    "disable_pqexec",
    "dns_max_ttl",
    "dns_nxdomain_ttl",
    "dns_zone_check_period",
    "idle_transaction_timeout",
    "ignore_startup_parameters",
    "job_name",
    "listen_addr",
    "listen_backlog",
    "listen_port",
    "load_balance_hosts",
    "log_connections",
    "log_disconnections",
    "log_pooler_errors",
    "log_stats",
    "logfile",
    "login_notify_message",
    "max_client_conn",
    "max_db_client_connections",
    "max_db_connections",
    "max_packet_size",
    "max_prepared_statements",
    "max_user_client_connections",
    "max_user_connections",
    "min_pool_size",
    "peer_id",
    "pidfile",
    "pkt_buf",
    "pool_idle_timeout",
    "pool_mode",
    "query_timeout",
    "query_wait_notify",
    "query_wait_timeout",
    "reserve_pool_size",
    "reserve_pool_timeout",
    "resolv_conf",
    "sbuf_loopcnt",
    "scram_iterations",
    "server_check_delay",
    "server_check_query",
    "server_connect_timeout",
    "server_fast_close",
    "server_idle_timeout",
    "server_lifetime",
    "server_login_retry",
    "server_reset_query",
    "server_reset_query_always",
    "server_round_robin",
    "server_tls13_ciphers",
    "server_tls_ca_file",
    "server_tls_cert_file",
    "server_tls_ciphers",
    "server_tls_key_file",
    "server_tls_protocols",
    "server_tls_sslmode",
    "so_reuseport",
    "stats_period",
    "stats_users",
    "syslog",
    "syslog_facility",
    "syslog_ident",
    "tcp_defer_accept",
    "tcp_keepalive",
    "tcp_keepcnt",
    "tcp_keepidle",
    "tcp_keepintvl",
    "tcp_socket_buffer",
    "tcp_user_timeout",
    "track_extra_parameters",
    "target_session_attrs",
    "transaction_timeout",
    "unix_socket_dir",
    "unix_socket_group",
    "unix_socket_mode",
    "user",
    "verbose",
];

/// `[databases]` connection parameters accepted by PgBouncer 1.26.1.
const DATABASE_SETTINGS: &[&str] = &[
    "dbname",
    "host",
    "port",
    "user",
    "password",
    "auth_user",
    "auth_dbname",
    "client_encoding",
    "datestyle",
    "timezone",
    "pool_size",
    "min_pool_size",
    "reserve_pool",
    "reserve_pool_size",
    "query_wait_timeout",
    "max_db_connections",
    "max_db_client_connections",
    "server_lifetime",
    "load_balance_hosts",
    "target_session_attrs",
    "pool_mode",
    "connect_query",
    "application_name",
    "auth_query",
];

/// `[users]` settings accepted by PgBouncer 1.26.1.
const USER_SETTINGS: &[&str] = &[
    "pool_mode",
    "pool_size",
    "reserve_pool_size",
    "max_user_connections",
    "transaction_timeout",
    "idle_transaction_timeout",
    "query_timeout",
    "query_wait_timeout",
    "client_idle_timeout",
    "max_user_client_connections",
];

/// Settings that PgBouncer applies only at startup. A reload keeps the
/// running value and logs the rejected change.
pub(crate) const NO_RELOAD_SETTINGS: &[&str] = &[
    "disable_pqexec",
    "job_name",
    "listen_addr",
    "listen_backlog",
    "listen_port",
    "pidfile",
    "pkt_buf",
    "resolv_conf",
    "so_reuseport",
    "track_extra_parameters",
    "unix_socket_dir",
    "unix_socket_group",
    "unix_socket_mode",
    "user",
];

/// A parsed configuration: the `[pgbouncer]` settings, the `[databases]` and
/// `[users]` sections, and the passwords from `auth_file`.
#[derive(Clone)]
pub struct TxnConfig {
    pub options: HashMap<String, String>,
    pub databases: HashMap<String, HashMap<String, String>>,
    pub users: HashMap<String, HashMap<String, String>>,
    pub config_path: PathBuf,
    pub passwords: HashMap<String, String>,
    pub auth_hba: Vec<AuthHbaRule>,
    pub server_tls: Arc<crate::txn_tls::ServerTlsConfig>,
}

/// One backend address from a database's comma-separated host list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackendHost {
    pub host: String,
    pub port: u16,
}

/// Host selection behavior for a configured backend host list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LoadBalanceHosts {
    Disable,
    RoundRobin,
}

/// Backend eligibility checks selected by `target_session_attrs`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TargetSessionAttrs {
    Any,
    ReadWrite,
    ReadOnly,
    Primary,
    Standby,
}

/// A loaded rule from `auth_hba_file`.
#[derive(Clone, Debug)]
pub struct AuthHbaRule {
    connection: HbaConnection,
    databases: Vec<String>,
    users: Vec<String>,
    address: Option<HbaAddress>,
    method: AuthHbaMethod,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AuthHbaMethod {
    Reject,
    Trust,
    Md5,
    Scram,
}

#[derive(Clone, Copy, Debug)]
enum HbaConnection {
    Local,
    Host,
}

#[derive(Clone, Copy, Debug)]
enum HbaAddress {
    Any,
    Network { address: IpAddr, prefix: u8 },
}

/// Effective limits for one pool. Server caps also apply across pools.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BackendLimits {
    pub reserve_pool_size: usize,
    pub min_pool_size: usize,
    pub max_db_connections: usize,
    pub max_user_connections: usize,
    pub reserve_pool_timeout: Duration,
    pub forced_user: bool,
}

/// Backend settings for one client database and user.
#[derive(Clone)]
pub struct Route {
    pub name: String,
    pub host: String,
    pub database: String,
    pub user: String,
    pub password: Option<String>,
    pub port: u16,
    pub hosts: Vec<BackendHost>,
    pub load_balance_hosts: LoadBalanceHosts,
    pub target_session_attrs: TargetSessionAttrs,
    pub server_tls: Arc<crate::txn_tls::ServerTlsConfig>,
    pub pool_size: usize,
    pub limits: BackendLimits,
    /// Minimum time between backend login attempts after a failure.
    pub server_login_retry: Duration,
    pub options: HashMap<String, String>,
}

impl Route {
    /// The effective pool mode. This runtime defaults to transaction mode.
    pub fn pool_mode(&self) -> &str {
        self.options
            .get("pool_mode")
            .map_or(DEFAULT_POOL_MODE, String::as_str)
    }

    /// Returns whether an existing pool can keep its backend and route state.
    /// Pool capacity, timer, and client-only settings can change in place.
    /// Backend identity and other pool settings require old connections to retire.
    pub fn same_pool_configuration(&self, other: &Self) -> bool {
        self.name == other.name
            && self.host == other.host
            && self.database == other.database
            && self.user == other.user
            && self.password == other.password
            && self.port == other.port
            && self.hosts == other.hosts
            && self.load_balance_hosts == other.load_balance_hosts
            && self.target_session_attrs == other.target_session_attrs
            && self.server_tls.fingerprint() == other.server_tls.fingerprint()
            && POOL_SETTINGS
                .iter()
                .all(|&key| self.options.get(key) == other.options.get(key))
    }
}

impl TxnConfig {
    /// Loads an INI file or a transaction-mode TOML file.
    ///
    /// Relative file paths resolve against the directory that holds the input
    /// file. This includes auth files and outbound TLS certificates.
    pub fn load(path: &Path) -> io::Result<Self> {
        let config_path = std::path::absolute(path)?;
        let source = fs::read_to_string(&config_path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("could not read {}: {error}", config_path.display()),
            )
        })?;
        let mut config = match detect(&source) {
            Format::Toml => Self::from_transaction_toml(&source)?,
            Format::Ini | Format::Unrecognized => Self::from_ini(&config_path)?,
        };
        config.config_path = config_path;
        config.validate()?;
        Ok(config)
    }

    /// Loads the same file again and keeps the settings that need a restart.
    pub fn reload(&self) -> io::Result<Self> {
        let mut next = Self::load(&self.config_path)?;
        for key in NO_RELOAD_SETTINGS {
            let running = self.options.get(*key).cloned();
            if next.options.get(*key) != running.as_ref() {
                log(
                    Level::Warning,
                    format!("setting {key} changed; restart to apply it"),
                );
            }
            match running {
                Some(value) => next.options.insert((*key).to_owned(), value),
                None => next.options.remove(*key),
            };
        }
        Ok(next)
    }

    /// The TCP address to listen on. An empty address disables TCP.
    /// Only loopback addresses are accepted.
    pub fn listen_socket(&self) -> io::Result<Option<SocketAddr>> {
        let Some(address) = self.options.get("listen_addr") else {
            return Ok(Some(SocketAddr::new(
                IpAddr::from_str(DEFAULT_LISTEN_ADDR).expect("valid loopback default"),
                self.listen_port()?,
            )));
        };
        if address.is_empty() {
            return Ok(None);
        }
        let ip: IpAddr = parse_value(address, "listen_addr")?;
        if !ip.is_loopback() {
            return Err(invalid("listen_addr must be a loopback address"));
        }
        Ok(Some(SocketAddr::new(ip, self.listen_port()?)))
    }

    /// The configured TCP port, including its default, for both TCP and Unix sockets.
    pub fn listen_port(&self) -> io::Result<u16> {
        match self.options.get("listen_port") {
            Some(value) => parse_port(value, "listen_port"),
            None => Ok(DEFAULT_LISTEN_PORT),
        }
    }

    /// Maximum number of pending connections on each listening socket.
    pub fn listen_backlog(&self) -> io::Result<u32> {
        self.options.get("listen_backlog").map_or(Ok(128), |value| {
            Ok(connection_count(value, "listen_backlog")? as u32)
        })
    }

    pub fn user_list_contains(&self, setting: &str, login: &str) -> bool {
        !login.is_empty()
            && self.options.get(setting).is_some_and(|users| {
                users
                    .split(|c: char| c == ',' || c.is_ascii_whitespace())
                    .any(|user| user == login)
            })
    }

    /// The directory for the Unix socket, or `None` when it is disabled.
    pub fn unix_socket_dir(&self) -> Option<PathBuf> {
        match self.options.get("unix_socket_dir") {
            Some(dir) if dir.is_empty() => None,
            Some(dir) => Some(PathBuf::from(dir)),
            None => Some(PathBuf::from(DEFAULT_UNIX_SOCKET_DIR)),
        }
    }

    /// The permission bits for the Unix socket file.
    pub fn unix_socket_mode(&self) -> io::Result<u32> {
        match self
            .options
            .get("unix_socket_mode")
            .filter(|v| !v.is_empty())
        {
            Some(value) => u32::from_str_radix(value, 8)
                .ok()
                .filter(|mode| *mode <= 0o7777)
                .ok_or_else(|| invalid(format!("invalid unix_socket_mode: {value}"))),
            None => Ok(DEFAULT_UNIX_SOCKET_MODE),
        }
    }

    /// Maximum number of accepted client connections.
    pub fn max_client_conn(&self) -> io::Result<usize> {
        match self.options.get("max_client_conn") {
            Some(value) => connection_count(value, "max_client_conn"),
            None => Ok(DEFAULT_MAX_CLIENT_CONN),
        }
    }

    /// Each frontend is charged to its logical database and submitted login user.
    pub fn client_limits(&self, database: &str, login_user: &str) -> io::Result<(usize, usize)> {
        let db = if database == "pgbouncer" {
            None
        } else {
            self.databases
                .get(database)
                .or_else(|| self.databases.get("*"))
        };
        Ok((
            self.effective_cap(db, "max_db_client_connections")?,
            self.effective_cap(self.users.get(login_user), "max_user_client_connections")?,
        ))
    }

    pub(crate) fn effective_cap(
        &self,
        scoped: Option<&HashMap<String, String>>,
        name: &str,
    ) -> io::Result<usize> {
        if let Some(value) = scoped.and_then(|options| options.get(name)) {
            let count = connection_count(value, name)?;
            if count != 0 {
                return Ok(count);
            }
        }
        option_count(&self.options, name)
    }

    /// Maximum time allowed for a client to finish startup and authentication.
    pub fn client_login_timeout(&self) -> io::Result<Duration> {
        duration_option(
            &self.options,
            "client_login_timeout",
            DEFAULT_CLIENT_LOGIN_TIMEOUT,
        )
    }

    /// Whether the TCP listener can share its address with another process.
    pub fn so_reuseport(&self) -> bool {
        self.options
            .get("so_reuseport")
            .and_then(|value| parse_bool(value).ok())
            .unwrap_or(false)
    }

    /// Returns the first matching authentication method from the HBA file.
    ///
    /// `None` represents a Unix socket and only matches `local` rules.
    pub(crate) fn auth_hba_method(
        &self,
        database: &str,
        user: &str,
        remote_ip: Option<IpAddr>,
    ) -> Option<AuthHbaMethod> {
        self.auth_hba
            .iter()
            .find(|rule| rule.matches(database, user, remote_ip))
            .map(|rule| rule.method)
    }

    #[cfg(test)]
    pub fn local_trust_allowed(
        &self,
        database: &str,
        user: &str,
        remote_ip: Option<IpAddr>,
    ) -> bool {
        self.auth_hba_method(database, user, remote_ip) == Some(AuthHbaMethod::Trust)
    }

    pub fn logfile(&self) -> Option<PathBuf> {
        self.options
            .get("logfile")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    pub fn pidfile(&self) -> Option<PathBuf> {
        self.options
            .get("pidfile")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    }

    /// Resolves a client's database and login user to a backend route.
    ///
    /// A `user=` on the database line forces the backend user. Otherwise the
    /// client's user is used. `[users]` settings are looked up by that backend
    /// user and override `[databases]`, which override `[pgbouncer]`.
    pub fn route(&self, database: &str, user: &str) -> io::Result<Route> {
        let db = self
            .databases
            .get(database)
            .or_else(|| self.databases.get("*"))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no such database: {database}"),
                )
            })?;
        let backend_user = db.get("user").map_or(user, String::as_str);
        let user_settings = self.users.get(backend_user);

        let host = db.get("host").map_or(DEFAULT_BACKEND_HOST, String::as_str);
        let port = match db.get("port") {
            Some(value) => parse_port(value, "port")?,
            None => DEFAULT_BACKEND_PORT,
        };
        let hosts = parse_backend_hosts(host, port)?;
        let pool_size = match user_settings
            .and_then(|settings| settings.get("pool_size"))
            .or_else(|| db.get("pool_size"))
        {
            Some(value) => connection_count(value, "pool_size")?,
            None => self.default_pool_size()?,
        };
        let password = db
            .get("password")
            .or_else(|| self.passwords.get(backend_user))
            .filter(|value| !value.is_empty())
            .cloned();

        let mut options = self.options.clone();
        for settings in [Some(db), user_settings].into_iter().flatten() {
            for (key, value) in settings {
                if !CONNECTION_SETTINGS.contains(&key.as_str()) {
                    options.insert(key.clone(), value.clone());
                }
            }
        }
        options.insert("pool_size".to_owned(), pool_size.to_string());
        let server_login_retry = parse_server_login_retry(&options)?;
        let load_balance_hosts = parse_load_balance_hosts(&options)?;
        let target_session_attrs = parse_target_session_attrs(&options)?;

        let limits = BackendLimits {
            reserve_pool_size: option_count(&options, "reserve_pool_size")?,
            min_pool_size: option_count(&options, "min_pool_size")?,
            max_db_connections: self.effective_cap(Some(db), "max_db_connections")?,
            max_user_connections: self.effective_cap(user_settings, "max_user_connections")?,
            reserve_pool_timeout: duration_option(
                &options,
                "reserve_pool_timeout",
                Duration::from_secs(5),
            )?,
            forced_user: db.contains_key("user"),
        };
        Ok(Route {
            limits,
            name: database.to_owned(),
            host: host.to_owned(),
            database: db.get("dbname").map_or(database, String::as_str).to_owned(),
            user: backend_user.to_owned(),
            password,
            port,
            hosts,
            load_balance_hosts,
            target_session_attrs,
            server_tls: self.server_tls.clone(),
            pool_size,
            server_login_retry,
            options,
        })
    }

    /// Returns whether a name resolves through the wildcard auto-database
    /// template instead of an explicit `[databases]` entry.
    pub fn is_auto_database(&self, database: &str) -> bool {
        !self.databases.contains_key(database) && self.databases.contains_key("*")
    }

    fn default_pool_size(&self) -> io::Result<usize> {
        match self.options.get("default_pool_size") {
            Some(value) => connection_count(value, "default_pool_size"),
            None => Ok(DEFAULT_POOL_SIZE),
        }
    }

    fn from_ini(path: &Path) -> io::Result<Self> {
        let mut parsed = Parsed::default();
        let mut section = Section::None;
        parse_ini_file(path, &mut parsed, &mut section, 0)?;

        let directory = base_directory(path);
        let mut options = parsed.options;
        for key in PATH_SETTINGS {
            if let Some(value) = options
                .get_mut(*key)
                .filter(|value| !value.is_empty() && value.as_str() != "<empty>")
            {
                *value = resolve(&directory, value)?;
            }
        }
        for settings in parsed.databases.values_mut() {
            for key in PATH_SETTINGS {
                if let Some(value) = settings
                    .get_mut(*key)
                    .filter(|value| !value.is_empty() && value.as_str() != "<empty>")
                {
                    *value = resolve(&directory, value)?;
                }
            }
        }
        set_transaction_defaults(&mut options);
        normalize_tls_options(&mut options)?;
        let server_tls = crate::txn_tls::ServerTlsConfig::load(&options)?;
        let passwords = match options.get("auth_file").filter(|value| !value.is_empty()) {
            Some(file) => parse_auth_file(Path::new(file))?,
            None => HashMap::new(),
        };
        let auth_hba = match options
            .get("auth_hba_file")
            .filter(|value| !value.is_empty())
        {
            Some(file) => parse_auth_hba_file(Path::new(file))?,
            None => Vec::new(),
        };

        Ok(Self {
            options,
            databases: parsed.databases,
            users: parsed.users,
            config_path: PathBuf::new(),
            passwords,
            auth_hba,
            server_tls,
        })
    }

    fn from_transaction_toml(source: &str) -> io::Result<Self> {
        let config: TransactionToml =
            toml::from_str(source).map_err(|error| invalid(error.to_string()))?;
        if config.pool_mode.as_deref().unwrap_or(DEFAULT_POOL_MODE) != "transaction" {
            return Err(invalid("pool_mode must be \"transaction\""));
        }
        if !config.listen.ip().is_loopback() || !config.backend.ip().is_loopback() {
            return Err(invalid(
                "listen and backend must both use loopback addresses",
            ));
        }
        if config.database.is_empty()
            || config.user.is_empty()
            || config.database.contains('\0')
            || config.user.contains('\0')
        {
            return Err(invalid(
                "database and user must be non-empty and contain no NUL bytes",
            ));
        }
        if config.database == "pgbouncer" {
            return Err(invalid("database name \"pgbouncer\" is reserved"));
        }
        if config.pool_size > i32::MAX as usize {
            return Err(invalid("pool_size exceeds the supported connection limit"));
        }

        let mut options = settings([
            ("listen_addr", config.listen.ip().to_string()),
            ("listen_port", config.listen.port().to_string()),
            ("pool_mode", "transaction".to_owned()),
            ("auth_type", "trust".to_owned()),
            ("unix_socket_dir", String::new()),
        ]);
        set_transaction_defaults(&mut options);
        normalize_tls_options(&mut options)?;
        let server_tls = crate::txn_tls::ServerTlsConfig::load(&options)?;
        let backend = settings([
            ("host", config.backend.ip().to_string()),
            ("port", config.backend.port().to_string()),
            ("dbname", config.database.clone()),
            ("user", config.user.clone()),
            ("pool_size", config.pool_size.to_string()),
        ]);
        Ok(Self {
            options,
            databases: HashMap::from([(config.database, backend)]),
            users: HashMap::new(),
            config_path: PathBuf::new(),
            // Login membership only: the TOML form admits the configured user
            // and no other name. The empty password means "no backend password".
            passwords: HashMap::from([(config.user, String::new())]),
            auth_hba: Vec::new(),
            server_tls,
        })
    }

    fn validate(&self) -> io::Result<()> {
        let listen = self.listen_socket()?;
        self.unix_socket_mode()?;
        self.default_pool_size()?;
        self.max_client_conn()?;
        self.client_login_timeout()?;
        parse_server_login_retry(&self.options)?;
        parse_load_balance_hosts(&self.options)?;
        parse_target_session_attrs(&self.options)?;
        for &(name, _, kind) in LIMIT_SETTINGS {
            if let Some(value) = self.options.get(name) {
                kind.normalize(name, value)?;
            }
        }
        if let Some(value) = self.options.get("server_reset_query_always") {
            parse_bool(value).map_err(invalid)?;
        }
        if let Some(value) = self.options.get("so_reuseport") {
            parse_bool(value).map_err(invalid)?;
        }
        if listen.is_none() && self.unix_socket_dir().is_none() {
            return Err(invalid(
                "at least one of listen_addr and unix_socket_dir must be enabled",
            ));
        }
        if let Some(mode) = self.options.get("pool_mode") {
            check_pool_mode(mode)?;
        }
        for (name, default) in [
            ("client_tls_sslmode", "disable"),
            ("server_tls_sslmode", "prefer"),
        ] {
            if let Some(value) = self.options.get(name) {
                if name == "client_tls_sslmode" {
                    validate_client_tls_sslmode(name, value).map_err(invalid)?;
                } else {
                    validate_tls_sslmode(name, value).map_err(invalid)?;
                }
            } else {
                validate_tls_sslmode(name, default).map_err(invalid)?;
            }
        }
        validate_client_tls_settings(&self.options)?;
        for (name, settings) in &self.databases {
            check_settings(&format!("database {name}"), settings)?;
        }
        for (name, settings) in &self.users {
            check_settings(&format!("user {name}"), settings)?;
        }
        self.validate_auth_method(self.options.get("auth_type").map(String::as_str))
    }

    pub(crate) fn validate_auth_method(&self, method: Option<&str>) -> io::Result<()> {
        if method == Some("hba") {
            if self.auth_hba.is_empty() {
                return Err(invalid("auth_type=hba requires a non-empty auth_hba_file"));
            }
            if self.passwords.is_empty() {
                return Err(invalid("auth_type=hba requires users in auth_file"));
            }
        }
        Ok(())
    }
}

impl AuthHbaRule {
    fn matches(&self, database: &str, user: &str, remote_ip: Option<IpAddr>) -> bool {
        let database_matches = self
            .databases
            .iter()
            .any(|item| item == "all" || item == database);
        let user_matches = self.users.iter().any(|item| item == "all" || item == user);
        let connection_matches = match (self.connection, remote_ip) {
            (HbaConnection::Local, None) => true,
            (HbaConnection::Host, Some(ip)) => {
                self.address.is_some_and(|address| address.matches(ip))
            }
            _ => false,
        };
        database_matches && user_matches && connection_matches
    }
}

impl HbaAddress {
    fn matches(self, ip: IpAddr) -> bool {
        match self {
            Self::Any => true,
            Self::Network { address, prefix } => match (address, ip) {
                (IpAddr::V4(network), IpAddr::V4(ip)) => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u32::MAX << (32 - prefix)
                    };
                    u32::from(network) & mask == u32::from(ip) & mask
                }
                (IpAddr::V6(network), IpAddr::V6(ip)) => {
                    let mask = if prefix == 0 {
                        0
                    } else {
                        u128::MAX << (128 - prefix)
                    };
                    u128::from(network) & mask == u128::from(ip) & mask
                }
                _ => false,
            },
        }
    }
}

fn parse_backend_hosts(hosts: &str, port: u16) -> io::Result<Vec<BackendHost>> {
    let hosts: Vec<_> = hosts.split(',').map(str::trim).map(str::to_owned).collect();
    if hosts.is_empty() || hosts.iter().any(String::is_empty) {
        return Err(invalid("database host list must not contain an empty host"));
    }
    Ok(hosts
        .into_iter()
        .map(|host| BackendHost { host, port })
        .collect())
}

fn parse_load_balance_hosts(options: &HashMap<String, String>) -> io::Result<LoadBalanceHosts> {
    let value = options
        .get("load_balance_hosts")
        .map_or("round-robin", String::as_str);
    match validate_load_balance_hosts(value)
        .map_err(invalid)?
        .as_str()
    {
        "disable" => Ok(LoadBalanceHosts::Disable),
        "round-robin" => Ok(LoadBalanceHosts::RoundRobin),
        _ => unreachable!("load balance validator returns a supported value"),
    }
}

fn parse_target_session_attrs(options: &HashMap<String, String>) -> io::Result<TargetSessionAttrs> {
    let value = options
        .get("target_session_attrs")
        .map_or("any", String::as_str);
    match validate_target_session_attrs(value)
        .map_err(invalid)?
        .as_str()
    {
        "any" => Ok(TargetSessionAttrs::Any),
        "read-write" => Ok(TargetSessionAttrs::ReadWrite),
        "read-only" => Ok(TargetSessionAttrs::ReadOnly),
        "primary" => Ok(TargetSessionAttrs::Primary),
        "standby" => Ok(TargetSessionAttrs::Standby),
        _ => unreachable!("target session validator returns a supported value"),
    }
}

fn parse_auth_hba_file(path: &Path) -> io::Result<Vec<AuthHbaRule>> {
    let source = fs::read_to_string(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("could not read auth_hba_file {}: {error}", path.display()),
        )
    })?;

    let mut rules = Vec::new();
    for (index, line) in source.lines().enumerate() {
        let location = format!("{}:{}", path.display(), index + 1);
        let fields = parse_hba_fields(line).map_err(|message| config_error(&location, message))?;
        if fields.is_empty() {
            continue;
        }

        let (connection, databases, users, address, method) = match fields.as_slice() {
            [kind, databases, users, method] if kind == "local" => {
                (HbaConnection::Local, databases, users, None, method)
            }
            [kind, databases, users, address, method]
                if matches!(kind.as_str(), "host" | "hostnossl") =>
            {
                (HbaConnection::Host, databases, users, Some(address), method)
            }
            [kind, ..] if kind == "hostssl" => {
                return Err(config_error(
                    &location,
                    "hostssl rules require client-facing TLS, which is not supported",
                ));
            }
            _ => {
                return Err(config_error(
                    &location,
                    "invalid auth_hba_file rule; expected local or host rule",
                ));
            }
        };

        let databases = parse_hba_selector(databases, &location, "database")?;
        let users = parse_hba_selector(users, &location, "user")?;
        let address = address
            .map(|address| parse_hba_address(address))
            .transpose()
            .map_err(|message| config_error(&location, message))?;
        let method = match method.as_str() {
            "trust" => AuthHbaMethod::Trust,
            "reject" => AuthHbaMethod::Reject,
            "md5" => AuthHbaMethod::Md5,
            "scram-sha-256" => AuthHbaMethod::Scram,
            _ => {
                return Err(config_error(
                    &location,
                    "only trust, reject, md5, and scram-sha-256 methods are supported in auth_hba_file",
                ));
            }
        };

        rules.push(AuthHbaRule {
            connection,
            databases,
            users,
            address,
            method,
        });
    }
    Ok(rules)
}

fn parse_hba_fields(line: &str) -> Result<Vec<String>, String> {
    let mut fields = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if quoted {
            match ch {
                '"' if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                '"' => quoted = false,
                _ => field.push(ch),
            }
        } else {
            match ch {
                '#' => break,
                '"' if field.is_empty() => quoted = true,
                c if c.is_whitespace() => {
                    if !field.is_empty() {
                        fields.push(std::mem::take(&mut field));
                    }
                }
                _ => field.push(ch),
            }
        }
    }
    if quoted {
        return Err("unterminated quoted field in auth_hba_file".to_owned());
    }
    if !field.is_empty() {
        fields.push(field);
    }
    Ok(fields)
}

fn parse_hba_selector(value: &str, location: &str, kind: &str) -> io::Result<Vec<String>> {
    let values: Vec<_> = value.split(',').map(str::to_owned).collect();
    if values.is_empty() || values.iter().any(String::is_empty) {
        return Err(config_error(
            location,
            format!("auth_hba_file {kind} selector must not be empty"),
        ));
    }
    Ok(values)
}

fn parse_hba_address(value: &str) -> Result<HbaAddress, String> {
    if value == "all" {
        return Ok(HbaAddress::Any);
    }
    let (address, prefix) = match value.split_once('/') {
        Some((address, prefix)) => {
            let address: IpAddr = address
                .parse()
                .map_err(|_| format!("invalid auth_hba_file address: {value}"))?;
            let prefix: u8 = prefix
                .parse()
                .map_err(|_| format!("invalid auth_hba_file network prefix: {value}"))?;
            (address, prefix)
        }
        None => {
            let address: IpAddr = value
                .parse()
                .map_err(|_| format!("invalid auth_hba_file address: {value}"))?;
            let prefix = if address.is_ipv4() { 32 } else { 128 };
            (address, prefix)
        }
    };
    let max_prefix = if address.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(format!("invalid auth_hba_file network prefix: {value}"));
    }
    Ok(HbaAddress::Network { address, prefix })
}

impl fmt::Debug for TxnConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxnConfig")
            .field("options", &self.options)
            .field("databases", &redact_sections(&self.databases))
            .field("users", &redact_sections(&self.users))
            .field("config_path", &self.config_path)
            .field("passwords", &self.passwords.keys().collect::<BTreeSet<_>>())
            .field("auth_hba", &self.auth_hba)
            .field("server_tls", &self.server_tls)
            .finish()
    }
}

impl fmt::Debug for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route")
            .field("name", &self.name)
            .field("host", &self.host)
            .field("database", &self.database)
            .field("user", &self.user)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("port", &self.port)
            .field("hosts", &self.hosts)
            .field("load_balance_hosts", &self.load_balance_hosts)
            .field("target_session_attrs", &self.target_session_attrs)
            .field("server_tls", &self.server_tls)
            .field("pool_size", &self.pool_size)
            .field("server_login_retry", &self.server_login_retry)
            .field("options", &self.options)
            .finish()
    }
}

fn redact_sections(
    sections: &HashMap<String, HashMap<String, String>>,
) -> BTreeMap<&str, BTreeMap<&str, &str>> {
    sections
        .iter()
        .map(|(name, settings)| {
            let settings: BTreeMap<&str, &str> = settings
                .iter()
                .map(|(key, value)| {
                    let value = if key == "password" {
                        REDACTED
                    } else {
                        value.as_str()
                    };
                    (key.as_str(), value)
                })
                .collect();
            (name.as_str(), settings)
        })
        .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransactionToml {
    listen: SocketAddr,
    backend: SocketAddr,
    database: String,
    user: String,
    pool_size: usize,
    #[serde(default)]
    pool_mode: Option<String>,
}

enum Format {
    /// A TOML document whose values are all top-level settings.
    Toml,
    /// An INI document. Its sections make it a table-valued TOML document,
    /// or the first line starts a section and TOML parsing fails.
    Ini,
    /// Neither format. The loader reports the TOML parse error.
    Unrecognized,
}

fn detect(source: &str) -> Format {
    match toml::from_str::<toml::Table>(source) {
        Ok(table) if table.values().any(|value| value.is_table()) => Format::Ini,
        Ok(_) => Format::Toml,
        Err(_) if starts_with_ini_directive(source) => Format::Ini,
        Err(_) => Format::Unrecognized,
    }
}

fn starts_with_ini_directive(source: &str) -> bool {
    source
        .lines()
        .map(str::trim_start)
        .find(|line| !line.is_empty() && !line.starts_with(['#', ';']))
        .is_some_and(|line| line.starts_with(['[', '%']))
}

#[derive(Default)]
struct Parsed {
    options: HashMap<String, String>,
    databases: HashMap<String, HashMap<String, String>>,
    users: HashMap<String, HashMap<String, String>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Section {
    None,
    Global,
    Databases,
    Users,
}

/// Parses one INI file into `parsed`. Mirrors the upstream grammar: `%include`,
/// `#` and `;` comments, `[section]` headers, `'quoted'` keys, and values that
/// run to the end of the line. A section stays open across an include.
fn parse_ini_file(
    path: &Path,
    parsed: &mut Parsed,
    section: &mut Section,
    depth: usize,
) -> io::Result<()> {
    let source = fs::read_to_string(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("could not read {}: {error}", path.display()),
        )
    })?;

    for (index, raw) in source.lines().enumerate() {
        let location = format!("{}:{}", path.display(), index + 1);
        let line = raw.trim_start();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }

        if let Some(rest) = line.strip_prefix("%include")
            && rest.starts_with([' ', '\t'])
            && !rest.trim().is_empty()
        {
            if depth >= MAX_INCLUDE_DEPTH {
                return Err(config_error(&location, "include nesting level too deep"));
            }
            let included = base_directory(path).join(rest.trim());
            parse_ini_file(&included, parsed, section, depth + 1).map_err(|error| {
                config_error(&location, format!("error processing include: {error}"))
            })?;
            continue;
        }

        if let Some(header) = line.strip_prefix('[') {
            let Some(end) = header.find(']') else {
                return Err(config_error(&location, "syntax error in section header"));
            };
            let trailing = header[end + 1..].trim();
            if !(trailing.is_empty() || trailing.starts_with(['#', ';'])) {
                return Err(config_error(&location, "syntax error in section header"));
            }
            *section = match &header[..end] {
                "pgbouncer" => Section::Global,
                "databases" => Section::Databases,
                "users" => Section::Users,
                name => {
                    return Err(config_error(
                        &location,
                        format!("invalid section \"{name}\""),
                    ));
                }
            };
            continue;
        }

        let Some((key, value)) = split_key_value(line) else {
            return Err(config_error(&location, "syntax error in configuration"));
        };
        let value = value.trim_end();
        match *section {
            Section::None => {
                return Err(config_error(&location, "setting outside of a section"));
            }
            Section::Global => {
                if !GLOBAL_SETTINGS.contains(&key) {
                    return Err(config_error(
                        &location,
                        format!("unrecognized parameter {key}"),
                    ));
                }
                parsed.options.insert(key.to_owned(), value.to_owned());
            }
            Section::Databases => {
                if key == "pgbouncer" {
                    return Err(config_error(
                        &location,
                        "database name \"pgbouncer\" is reserved",
                    ));
                }
                let settings = parse_settings(value, DATABASE_SETTINGS, "connection parameter")
                    .map_err(|message| config_error(&location, message))?;
                parsed.databases.insert(key.to_owned(), settings);
            }
            Section::Users => {
                let settings = parse_settings(value, USER_SETTINGS, "user parameter")
                    .map_err(|message| config_error(&location, message))?;
                parsed.users.insert(key.to_owned(), settings);
            }
        }
    }
    Ok(())
}

/// Splits `key = value` or `'quoted key' = value`. The value keeps everything
/// after the first `=`, with leading blanks removed.
fn split_key_value(line: &str) -> Option<(&str, &str)> {
    let (key, rest) = match line.strip_prefix('\'') {
        Some(quoted) => {
            let end = quoted.find('\'')?;
            if end == 0 {
                return None;
            }
            (&quoted[..end], &quoted[end + 1..])
        }
        None => {
            let end = line
                .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '*')))
                .unwrap_or(line.len());
            if end == 0 {
                return None;
            }
            (&line[..end], &line[end..])
        }
    };
    let value = rest
        .trim_start_matches([' ', '\t'])
        .strip_prefix('=')?
        .trim_start_matches([' ', '\t']);
    Some((key, value))
}

/// Parses `name=value name='quoted value'` pairs as PgBouncer connection
/// strings do. Inside quotes, `''` stands for one quote character.
fn parse_pairs(input: &str) -> Result<Vec<(String, String)>, String> {
    let bytes = input.as_bytes();
    let mut pairs = Vec::new();
    let mut pos = 0;
    loop {
        pos = skip_blanks(bytes, pos);
        if pos >= bytes.len() {
            return Ok(pairs);
        }

        let key_start = pos;
        while pos < bytes.len() && bytes[pos] != b'=' && bytes[pos] != b' ' {
            pos += 1;
        }
        let key = &bytes[key_start..pos];
        pos = skip_blanks(bytes, pos);
        if key.is_empty() || bytes.get(pos) != Some(&b'=') {
            return Err("syntax error in connection string".to_owned());
        }
        pos = skip_blanks(bytes, pos + 1);

        let mut value = Vec::new();
        if bytes.get(pos) == Some(&b'\'') {
            pos += 1;
            loop {
                match bytes.get(pos) {
                    None => return Err("unterminated quoted value in connection string".to_owned()),
                    Some(&b'\'') if bytes.get(pos + 1) == Some(&b'\'') => {
                        value.push(b'\'');
                        pos += 2;
                    }
                    Some(&b'\'') => {
                        pos += 1;
                        break;
                    }
                    Some(&byte) => {
                        value.push(byte);
                        pos += 1;
                    }
                }
            }
        } else {
            let start = pos;
            while pos < bytes.len() && bytes[pos] != b' ' {
                pos += 1;
            }
            value.extend_from_slice(&bytes[start..pos]);
        }

        let key = String::from_utf8(key.to_vec()).map_err(|_| "invalid parameter name")?;
        if value.is_empty() {
            return Err(format!("empty value for {key}"));
        }
        let value = String::from_utf8(value).map_err(|_| "invalid parameter value")?;
        pairs.push((key, value));
    }
}

fn skip_blanks(bytes: &[u8], mut pos: usize) -> usize {
    while matches!(bytes.get(pos), Some(b' ' | b'\t')) {
        pos += 1;
    }
    pos
}

fn parse_settings(
    input: &str,
    allowed: &[&str],
    kind: &str,
) -> Result<HashMap<String, String>, String> {
    let mut settings = HashMap::new();
    for (key, value) in parse_pairs(input)? {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unrecognized {kind}: {key}"));
        }
        let key = if key == "reserve_pool" {
            "reserve_pool_size".to_owned()
        } else {
            key
        };
        // Keep inheritance on the configuration side so every caller sees the
        // same effective value, including after a reload.
        if value == "-1"
            && matches!(
                key.as_str(),
                "query_wait_timeout" | "pool_size" | "reserve_pool_size" | "min_pool_size"
            )
        {
            settings.remove(&key);
            continue;
        }
        if matches!(
            key.as_str(),
            "server_lifetime"
                | "client_idle_timeout"
                | "query_timeout"
                | "transaction_timeout"
                | "idle_transaction_timeout"
        ) && value.parse::<f64>() == Ok(0.0)
        {
            settings.remove(&key);
            continue;
        }
        settings.insert(key, value);
    }
    Ok(settings)
}

/// Loads `auth_file` lines of the form `"user" "password"`. A doubled quote
/// inside a quoted token is one literal quote. Lines starting with `;` are
/// comments. Error messages never echo the line, because it holds a secret.
fn parse_auth_file(path: &Path) -> io::Result<HashMap<String, String>> {
    let source = fs::read_to_string(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("could not read auth_file {}: {error}", path.display()),
        )
    })?;

    let mut users = HashMap::new();
    for (index, line) in source.lines().enumerate() {
        let line = line.trim_start();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let malformed = || {
            config_error(
                &format!("{}:{}", path.display(), index + 1),
                "broken auth file line",
            )
        };
        let (user, rest) = parse_quoted(line).ok_or_else(malformed)?;
        let (password, _) = parse_quoted(rest.trim_start()).ok_or_else(malformed)?;
        users.insert(user, password);
    }
    Ok(users)
}

fn parse_quoted(input: &str) -> Option<(String, &str)> {
    let body = input.strip_prefix('"')?;
    let mut value = String::new();
    let mut chars = body.char_indices();
    while let Some((index, ch)) = chars.next() {
        if ch != '"' {
            value.push(ch);
        } else if body[index + 1..].starts_with('"') {
            value.push('"');
            chars.next();
        } else {
            return Some((value, &body[index + 1..]));
        }
    }
    None
}

fn base_directory(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn resolve(directory: &Path, value: &str) -> io::Result<String> {
    directory
        .join(value)
        .into_os_string()
        .into_string()
        .map_err(|_| invalid(format!("path is not valid UTF-8: {value}")))
}

fn check_pool_mode(mode: &str) -> io::Result<()> {
    if POOL_MODES.contains(&mode) {
        Ok(())
    } else {
        Err(invalid(format!("invalid pool mode: {mode}")))
    }
}

/// Validates outbound TLS modes supported by the transaction runtime.
pub fn validate_tls_sslmode(name: &str, value: &str) -> Result<String, String> {
    let normalized = value.to_ascii_lowercase();
    match normalized.as_str() {
        "disable" | "allow" | "prefer" | "require" | "verify-ca" | "verify-full" => Ok(normalized),
        _ => Err(format!("invalid {name}: {value}")),
    }
}

/// Validates and normalizes the backend host selection setting.
pub fn validate_load_balance_hosts(value: &str) -> Result<String, String> {
    match value.to_ascii_lowercase().as_str() {
        "disable" => Ok("disable".to_owned()),
        "round-robin" => Ok("round-robin".to_owned()),
        _ => Err(format!("invalid load_balance_hosts: {value}")),
    }
}

/// Validates and normalizes the backend target eligibility setting.
pub fn validate_target_session_attrs(value: &str) -> Result<String, String> {
    match value.to_ascii_lowercase().as_str() {
        "any" => Ok("any".to_owned()),
        "read-write" => Ok("read-write".to_owned()),
        "read-only" => Ok("read-only".to_owned()),
        "primary" => Ok("primary".to_owned()),
        "standby" => Ok("standby".to_owned()),
        _ => Err(format!("invalid target_session_attrs: {value}")),
    }
}

fn validate_client_tls_sslmode(name: &str, value: &str) -> Result<(), String> {
    if value.eq_ignore_ascii_case("disable") {
        Ok(())
    } else {
        Err(format!(
            "{name}={value} requires client-facing TLS, which is not supported"
        ))
    }
}

fn check_settings(scope: &str, settings: &HashMap<String, String>) -> io::Result<()> {
    if let Some(mode) = settings.get("pool_mode") {
        check_pool_mode(mode).map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    if let Some(port) = settings.get("port") {
        parse_port(port, "port").map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    if let Some(host) = settings.get("host") {
        let port = settings
            .get("port")
            .map(|value| parse_port(value, "port"))
            .transpose()?
            .unwrap_or(DEFAULT_BACKEND_PORT);
        parse_backend_hosts(host, port).map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    if let Some(size) = settings.get("pool_size") {
        connection_count(size, "pool_size")
            .map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    for (key, value) in settings {
        if let Some(result) = normalize_limit_setting(key, value) {
            result.map_err(|error| invalid(format!("{scope}: {error}")))?;
        }
    }
    if let Some(mode) = settings.get("load_balance_hosts") {
        parse_load_balance_hosts(&HashMap::from([(
            "load_balance_hosts".to_owned(),
            mode.clone(),
        )]))
        .map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    if let Some(attrs) = settings.get("target_session_attrs") {
        parse_target_session_attrs(&HashMap::from([(
            "target_session_attrs".to_owned(),
            attrs.clone(),
        )]))
        .map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    if let Some(mode) = settings.get("server_tls_sslmode") {
        validate_tls_sslmode("server_tls_sslmode", mode)
            .map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    Ok(())
}

fn parse_value<T: FromStr>(value: &str, what: &str) -> io::Result<T> {
    value
        .parse()
        .map_err(|_| invalid(format!("invalid {what}: {value}")))
}

fn parse_port(value: &str, what: &str) -> io::Result<u16> {
    match parse_value::<u16>(value, what)? {
        0 => Err(invalid(format!("invalid {what}: {value}"))),
        port => Ok(port),
    }
}

fn connection_count(value: &str, what: &str) -> io::Result<usize> {
    let count = parse_value::<u32>(value, what)?;
    if count > i32::MAX as u32 {
        return Err(invalid(format!(
            "{what} exceeds the supported connection limit"
        )));
    }
    Ok(count as usize)
}

fn option_count(options: &HashMap<String, String>, name: &str) -> io::Result<usize> {
    options
        .get(name)
        .map_or(Ok(0), |value| connection_count(value, name))
}

impl LimitKind {
    fn normalize(self, name: &str, value: &str) -> io::Result<String> {
        match self {
            Self::Count => Ok(connection_count(value, name)?.to_string()),
            Self::Boolean => Ok(if parse_bool(value).map_err(invalid)? {
                "1"
            } else {
                "0"
            }
            .to_owned()),
            Self::ScramIterations => {
                let count = parse_value::<u32>(value, name)?;
                let maximum = crate::txn_startup::MAX_SCRAM_ITERATIONS;
                if !(1..=maximum).contains(&count) {
                    return Err(invalid(format!(
                        "scram_iterations must be between 1 and {maximum}"
                    )));
                }
                Ok(count.to_string())
            }
            Self::Seconds => Ok(parse_duration(value, name)?.as_secs_f64().to_string()),
        }
    }
}

pub(crate) fn normalize_limit_setting(name: &str, value: &str) -> Option<io::Result<String>> {
    LIMIT_SETTINGS
        .iter()
        .find(|(key, _, _)| *key == name)
        .map(|(_, _, kind)| kind.normalize(name, value))
}

fn parse_server_login_retry(options: &HashMap<String, String>) -> io::Result<Duration> {
    duration_option(options, "server_login_retry", DEFAULT_SERVER_LOGIN_RETRY)
}

pub(crate) fn duration_option(
    options: &HashMap<String, String>,
    name: &str,
    default: Duration,
) -> io::Result<Duration> {
    options
        .get(name)
        .map_or(Ok(default), |value| parse_duration(value, name))
}

fn parse_duration(value: &str, name: &str) -> io::Result<Duration> {
    let seconds = value.parse::<f64>().map_err(|_| {
        invalid(format!(
            "{name} must be a non-negative number of seconds: {value}"
        ))
    })?;
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(invalid(format!(
            "{name} must be a non-negative number of seconds: {value}"
        )));
    }
    let duration = Duration::try_from_secs_f64(seconds)
        .map_err(|_| invalid(format!("{name} is outside the supported range: {value}")))?;
    if duration.as_micros() > u128::from(u64::MAX) {
        return Err(invalid(format!(
            "{name} is outside the supported range: {value}"
        )));
    }
    Ok(duration)
}

pub(crate) fn set_transaction_defaults(options: &mut HashMap<String, String>) {
    let other_defaults = [
        ("admin_users", ""),
        ("auth_type", crate::txn_startup::DEFAULT_AUTH_TYPE),
        ("stats_users", ""),
        ("pool_mode", "transaction"),
        ("load_balance_hosts", "round-robin"),
        ("target_session_attrs", "any"),
        ("server_reset_query", "DISCARD ALL"),
        ("server_reset_query_always", "0"),
        ("server_check_query", "<empty>"),
        ("server_tls_sslmode", "prefer"),
    ];
    for (name, value) in other_defaults
        .into_iter()
        .chain(LIMIT_SETTINGS.iter().map(|&(name, value, _)| (name, value)))
    {
        options
            .entry(name.to_owned())
            .or_insert_with(|| value.to_owned());
    }
}

fn normalize_tls_options(options: &mut HashMap<String, String>) -> io::Result<()> {
    if let Some(value) = options.get_mut("server_tls_sslmode") {
        *value = validate_tls_sslmode("server_tls_sslmode", value).map_err(invalid)?;
    }
    if let Some(value) = options.get_mut("client_tls_sslmode") {
        validate_client_tls_sslmode("client_tls_sslmode", value).map_err(invalid)?;
        *value = "disable".to_owned();
    }
    Ok(())
}

fn validate_client_tls_settings(options: &HashMap<String, String>) -> io::Result<()> {
    for name in UNSUPPORTED_CLIENT_TLS_SETTINGS {
        if options
            .get(*name)
            .is_some_and(|value| !value.is_empty() && value != "<empty>")
        {
            return Err(invalid(format!(
                "{name} requires client-facing TLS, which is not supported"
            )));
        }
    }
    if let Some(protocols) = options
        .get("client_tls_protocols")
        .filter(|value| !value.is_empty() && value.as_str() != "<empty>")
        // The upstream SSL fixture sets this while client TLS remains disabled.
        && !protocols.eq_ignore_ascii_case("all")
    {
        return Err(invalid(
            "client_tls_protocols requires client-facing TLS, which is not supported",
        ));
    }
    Ok(())
}

pub(crate) fn bool_option(
    options: &HashMap<String, String>,
    name: &str,
    default: bool,
) -> io::Result<bool> {
    options.get(name).map_or(Ok(default), |value| {
        parse_bool(value).map_err(|error| invalid(format!("{name}: {error}")))
    })
}

fn parse_bool(value: &str) -> Result<bool, String> {
    match value.to_ascii_lowercase().as_str() {
        "1" | "yes" | "true" | "on" => Ok(true),
        "0" | "no" | "false" | "off" => Ok(false),
        _ => Err(format!("invalid boolean value: {value}")),
    }
}

fn settings<const N: usize>(pairs: [(&str, String); N]) -> HashMap<String, String> {
    pairs
        .into_iter()
        .map(|(key, value)| (key.to_owned(), value))
        .collect()
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn config_error(location: &str, message: impl Display) -> io::Error {
    invalid(format!("{location}: {message}"))
}

/// Severity of a log line. Labels follow the upstream log format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Log,
    Warning,
    Error,
}

impl Level {
    fn label(self) -> &'static str {
        match self {
            Level::Log => "LOG",
            Level::Warning => "WARNING",
            Level::Error => "ERROR",
        }
    }
}

#[derive(Default)]
struct LogSink {
    file: Option<File>,
    quiet: bool,
}

static LOG_SINK: Mutex<LogSink> = Mutex::new(LogSink {
    file: None,
    quiet: false,
});

fn lock_sink() -> MutexGuard<'static, LogSink> {
    LOG_SINK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn open_logfile(path: Option<&Path>) -> io::Result<Option<File>> {
    path.map(|path| OpenOptions::new().create(true).append(true).open(path))
        .transpose()
}

/// Opens the logfile and sets whether to echo to standard error. A logfile
/// that cannot be opened is an error. Configuration is not applied then.
pub fn configure_log(logfile: Option<&Path>, quiet: bool) -> io::Result<()> {
    let file = open_logfile(logfile)?;
    let mut sink = lock_sink();
    sink.file = file;
    sink.quiet = quiet;
    Ok(())
}

/// Reopens the logfile after a reload. The quiet setting is kept.
pub fn reopen_log(logfile: Option<&Path>) -> io::Result<()> {
    let file = open_logfile(logfile)?;
    lock_sink().file = file;
    Ok(())
}

/// Writes one log line to the logfile, and to standard error unless quiet.
pub fn log(level: Level, message: impl AsRef<str>) {
    let line = format!(
        "{} [{}] {}: {}\n",
        timestamp(),
        std::process::id(),
        level.label(),
        message.as_ref()
    );
    let mut sink = lock_sink();
    if let Some(file) = sink.file.as_mut() {
        let _ = file.write_all(line.as_bytes());
    }
    if !sink.quiet {
        let _ = io::stderr().write_all(line.as_bytes());
    }
}

/// Applies a reload to a shared configuration. The old configuration stays in
/// place when the reload or the logfile reopen fails.
pub fn reload_shared(shared: &RwLock<TxnConfig>) -> io::Result<()> {
    let next = {
        let current = shared
            .read()
            .map_err(|_| invalid("configuration lock is poisoned"))?;
        current.reload()?
    };
    reopen_log(next.logfile().as_deref())?;
    *shared
        .write()
        .map_err(|_| invalid("configuration lock is poisoned"))? = next;
    Ok(())
}

fn timestamp() -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let seconds = now.as_secs() as i64;
    let (year, month, day) = civil_from_days(seconds.div_euclid(86_400));
    let second_of_day = seconds.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}.{:03} UTC",
        second_of_day / 3600,
        second_of_day / 60 % 60,
        second_of_day % 60,
        now.subsec_millis()
    )
}

/// Converts days since 1970-01-01 to a proleptic Gregorian date.
pub(crate) fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month as u32, day as u32)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(name: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "pgbrouncer-txn-config-{name}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir_all(&path).unwrap();
            Self(path)
        }

        fn write(&self, name: &str, contents: &str) -> PathBuf {
            let path = self.0.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(&path, contents).unwrap();
            path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    const USERLIST: &str =
        "\"bouncer\" \"zzzz\"\n;comment\n\"puser1\" \"foo\"\n\"puser2\" \"bar\"\n";

    fn upstream_style_ini() -> &'static str {
        "[pgbouncer]\n\
         listen_addr = 127.0.0.1\n\
         listen_port = 6667\n\
         unix_socket_dir = \n\
         auth_type = trust\n\
         auth_file = userlist.txt\n\
         logfile = logs/test.log\n\
         pool_mode = statement\n\
         default_pool_size = 5\n\
         ignore_startup_parameters = extra_float_digits\n\
         \n\
         [databases]\n\
         p0 = port=6666 host=127.0.0.1 dbname=p0 user=bouncer pool_size=2 reserve_pool_size=2\n\
         p3x = port=6666 host=127.0.0.1 dbname=p0 user=bouncer pool_mode=transaction\n\
         p8 = port=6666 host=127.0.0.1 dbname=p0 connect_query='set enable_seqscan=off; set enable_nestloop=off'\n\
         p62 = port=6666 host=127.0.0.1 dbname=p6\n\
         \n\
         [users]\n\
         puser1 = pool_mode=transaction idle_transaction_timeout=6\n\
         poolsize1 = pool_size=1\n"
    }

    #[test]
    fn ini_routes_merge_database_user_and_global_settings() {
        let dir = TestDir::new("routes");
        dir.write("userlist.txt", USERLIST);
        let path = dir.write("test.ini", upstream_style_ini());

        let config = TxnConfig::load(&path).unwrap();

        assert_eq!(
            config.listen_socket().unwrap().unwrap().to_string(),
            "127.0.0.1:6667"
        );
        assert_eq!(config.unix_socket_dir(), None);
        assert_eq!(config.logfile(), Some(dir.0.join("logs/test.log")));

        let route = config.route("p3x", "bouncer").unwrap();
        assert_eq!(route.name, "p3x");
        assert_eq!(route.database, "p0");
        assert_eq!(route.user, "bouncer");
        assert_eq!(route.host, "127.0.0.1");
        assert_eq!(route.port, 6666);
        assert_eq!(route.password.as_deref(), Some("zzzz"));
        assert_eq!(route.pool_size, 5);
        assert_eq!(route.server_login_retry, Duration::from_secs(15));
        assert_eq!(route.pool_mode(), "transaction");

        let route = config.route("p0", "bouncer").unwrap();
        assert_eq!(route.pool_size, 2);
        assert_eq!(route.pool_mode(), "statement");
        assert_eq!(
            route.options.get("pool_size").map(String::as_str),
            Some("2")
        );

        let route = config.route("p8", "bouncer").unwrap();
        assert_eq!(
            route.options.get("connect_query").map(String::as_str),
            Some("set enable_seqscan=off; set enable_nestloop=off")
        );

        let route = config.route("p62", "puser2").unwrap();
        assert_eq!(route.user, "puser2");
        assert_eq!(route.password.as_deref(), Some("bar"));
        assert_eq!(route.port, 6666);
        assert_eq!(route.database, "p6");

        let route = config.route("p62", "puser1").unwrap();
        assert_eq!(route.pool_mode(), "transaction");
        assert_eq!(
            route
                .options
                .get("idle_transaction_timeout")
                .map(String::as_str),
            Some("6")
        );

        let route = config.route("p62", "poolsize1").unwrap();
        assert_eq!(route.pool_size, 1);

        assert_eq!(
            config.route("missing", "bouncer").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    #[test]
    fn wildcard_database_routes_unknown_names_and_exact_entries_win() {
        let dir = TestDir::new("wildcard-routes");
        let path = dir.write(
            "config.ini",
            "[databases]\n* = host=127.0.0.1 dbname=template user=forced\n\
             known = host=127.0.0.1 dbname=explicit\n\
             [pgbouncer]\nauth_type = trust\n",
        );
        let config = TxnConfig::load(&path).unwrap();

        let automatic = config.route("created", "client").unwrap();
        assert_eq!(automatic.name, "created");
        assert_eq!(automatic.database, "template");
        assert_eq!(automatic.user, "forced");
        assert!(automatic.limits.forced_user);
        assert!(config.is_auto_database("created"));

        let explicit = config.route("known", "client").unwrap();
        assert_eq!(explicit.database, "explicit");
        assert!(!config.is_auto_database("known"));
        assert_eq!(config.route("missing", "client").unwrap().name, "missing");
    }

    #[test]
    fn pool_configuration_tracks_credentials_but_allows_capacity_changes() {
        let dir = TestDir::new("pool-configuration");
        dir.write("userlist.txt", USERLIST);
        let path = dir.write("test.ini", upstream_style_ini());
        let config = TxnConfig::load(&path).unwrap();
        let original = config.route("p0", "bouncer").unwrap();

        let mut resized = original.clone();
        resized.pool_size += 1;
        resized
            .options
            .insert("pool_size".to_owned(), "3".to_owned());
        resized
            .options
            .insert("default_pool_size".to_owned(), "9".to_owned());
        resized
            .options
            .insert("max_prepared_statements".to_owned(), "2".to_owned());
        assert!(original.same_pool_configuration(&resized));

        let mut new_password = original.clone();
        new_password.password = Some("changed".to_owned());
        assert!(!original.same_pool_configuration(&new_password));

        let mut new_tls = original.clone();
        new_tls
            .options
            .insert("server_tls_protocols".to_owned(), "secure".to_owned());
        assert!(!original.same_pool_configuration(&new_tls));
    }

    #[test]
    fn server_login_retry_uses_upstream_default_and_accepts_fractional_seconds() {
        assert_eq!(
            parse_server_login_retry(&HashMap::new()).unwrap(),
            Duration::from_secs(15)
        );
        let options = HashMap::from([("server_login_retry".to_owned(), "0.125".to_owned())]);
        assert_eq!(
            parse_server_login_retry(&options).unwrap(),
            Duration::from_millis(125)
        );

        for value in ["-1", "NaN", "inf", "invalid"] {
            let options = HashMap::from([("server_login_retry".to_owned(), value.to_owned())]);
            assert!(parse_server_login_retry(&options).is_err(), "{value}");
        }
    }

    #[test]
    fn route_uses_configured_server_login_retry() {
        let dir = TestDir::new("server-login-retry");
        let path = dir.write(
            "retry.ini",
            "[pgbouncer]\nserver_login_retry = 0.125\n\
             [databases]\napp = host=127.0.0.1 dbname=app\n",
        );
        let route = TxnConfig::load(&path)
            .unwrap()
            .route("app", "appuser")
            .unwrap();

        assert_eq!(route.server_login_retry, Duration::from_millis(125));
    }

    #[test]
    fn includes_resolve_from_the_including_file() {
        let dir = TestDir::new("include");
        dir.write("userlist.txt", USERLIST);
        dir.write(
            "dbs/extra.ini",
            "p9 = host=127.0.0.1 dbname=p0 user=bouncer\n",
        );
        let path = dir.write(
            "conf/test.ini",
            "[pgbouncer]\nauth_file = ../userlist.txt\nlisten_port = 6700\n\
             [databases]\n%include ../dbs/extra.ini\n",
        );

        let config = TxnConfig::load(&path).unwrap();

        assert_eq!(config.listen_socket().unwrap().unwrap().port(), 6700);
        assert_eq!(config.route("p9", "x").unwrap().database, "p0");
        assert_eq!(
            config.passwords.get("puser2").map(String::as_str),
            Some("bar")
        );
    }

    #[test]
    fn rejects_unknown_settings_and_unsafe_listeners() {
        let dir = TestDir::new("reject");
        let cases = [
            "[pgbouncer]\nbogus = 1\n",
            "[pgbouncer]\nlisten_addr = 0.0.0.0\n",
            "[pgbouncer]\npool_mode = fast\n",
            "[pgbouncer]\nserver_login_retry = NaN\n",
            "[pgbouncer]\nclient_idle_timeout = NaN\n",
            "[pgbouncer]\nidle_transaction_timeout = NaN\n",
            "[pgbouncer]\nquery_timeout = NaN\n",
            "[pgbouncer]\ntransaction_timeout = NaN\n",
            "[databases]\np = host=127.0.0.1 nope=1\n",
            "[databases]\npgbouncer = host=127.0.0.1\n",
            "[databases]\nq = host=127.0.0.1 pool_size=-2\n",
            "[unknown]\nx = y\n",
            "listen_port = 6432\n",
        ];
        for (index, case) in cases.iter().enumerate() {
            let path = dir.write(&format!("bad{index}.ini"), case);
            assert!(TxnConfig::load(&path).is_err(), "case {index} was accepted");
        }

        // A multi-host database keeps each configured host in its route.
        let path = dir.write("hosts.ini", "[databases]\np = host=a,b\n");
        let config = TxnConfig::load(&path).unwrap();
        let route = config.route("p", "u").unwrap();
        assert_eq!(route.hosts.len(), 2);
        assert_eq!(route.hosts[0].host, "a");
        assert_eq!(route.hosts[1].host, "b");
    }

    #[test]
    fn outbound_tls_modes_are_accepted_but_client_tls_is_rejected() {
        let dir = TestDir::new("tls-modes");
        for (index, mode) in [
            "disable",
            "allow",
            "prefer",
            "require",
            "verify-ca",
            "verify-full",
        ]
        .iter()
        .enumerate()
        {
            let path = dir.write(
                &format!("server-tls{index}.ini"),
                &format!("[pgbouncer]\nserver_tls_sslmode = {mode}\n"),
            );
            assert!(
                TxnConfig::load(&path).is_ok(),
                "server mode {mode} was rejected"
            );
        }

        let path = dir.write(
            "server-tls-case.ini",
            "[pgbouncer]\nserver_tls_sslmode = VERIFY-FULL\n",
        );
        let config = TxnConfig::load(&path).unwrap();
        assert_eq!(
            config.options.get("server_tls_sslmode").map(String::as_str),
            Some("verify-full")
        );
        assert_eq!(
            config.server_tls.mode(),
            crate::txn_tls::SslMode::VerifyFull
        );

        let compatible_path = dir.write(
            "upstream-client-tls-protocols.ini",
            "[pgbouncer]\nclient_tls_protocols = all\n",
        );
        assert!(TxnConfig::load(&compatible_path).is_ok());

        let cases = [
            "[pgbouncer]\nclient_tls_sslmode = allow\n",
            "[pgbouncer]\nclient_tls_sslmode = prefer\n",
            "[pgbouncer]\nclient_tls_sslmode = require\n",
            "[pgbouncer]\nclient_tls_sslmode = verify-ca\n",
            "[pgbouncer]\nclient_tls_sslmode = verify-full\n",
            "[pgbouncer]\nclient_tls_cert_file = client.crt\n",
            "[pgbouncer]\nclient_tls_key_file = client.key\n",
            "[pgbouncer]\nclient_tls_ca_file = ca.crt\n",
            "[pgbouncer]\nclient_tls_protocols = secure\n",
        ];

        for (index, source) in cases.iter().enumerate() {
            let path = dir.write(&format!("tls{index}.ini"), source);
            assert!(TxnConfig::load(&path).is_err(), "case {index} was accepted");
        }
    }

    #[test]
    fn quoted_connection_values_keep_spaces_and_quotes() {
        assert_eq!(
            parse_pairs("a='x y' b='it''s' c=d").unwrap(),
            vec![
                ("a".to_owned(), "x y".to_owned()),
                ("b".to_owned(), "it's".to_owned()),
                ("c".to_owned(), "d".to_owned()),
            ]
        );
        assert!(parse_pairs("a=").is_err());
        assert!(parse_pairs("a='open").is_err());
        assert!(parse_pairs("=x").is_err());
    }

    #[test]
    fn auth_file_accepts_doubled_quotes_and_comments() {
        let dir = TestDir::new("auth");
        let path = dir.write(
            "userlist.txt",
            ";comment\n\"quo\"\"te\" \"pa ss\"\n\"bob\" \"\"\n",
        );

        let users = parse_auth_file(&path).unwrap();

        assert_eq!(users.get("quo\"te").map(String::as_str), Some("pa ss"));
        assert_eq!(users.get("bob").map(String::as_str), Some(""));
    }

    #[test]
    fn transaction_toml_is_detected_and_routes_to_the_backend() {
        let dir = TestDir::new("toml");
        let source = "listen = \"127.0.0.1:6432\"\nbackend = \"127.0.0.1:5432\"\n\
                      database = \"app\"\nuser = \"app_user\"\npool_size = 5\n\
                      pool_mode = \"transaction\"\n";
        let path = dir.write("txn.toml", source);

        let config = TxnConfig::load(&path).unwrap();

        assert_eq!(
            config.listen_socket().unwrap().unwrap().to_string(),
            "127.0.0.1:6432"
        );
        let route = config.route("app", "app_user").unwrap();
        assert_eq!(route.user, "app_user");
        assert_eq!(route.port, 5432);
        assert_eq!(route.pool_size, 5);
        assert_eq!(route.password, None);
        assert_eq!(route.pool_mode(), "transaction");
        assert!(config.passwords.contains_key("app_user"));
        assert!(!config.passwords.contains_key("someone_else"));
    }

    #[test]
    fn legacy_five_key_toml_defaults_to_transaction_mode() {
        let session = "listen = \"127.0.0.1:6432\"\nbackend = \"127.0.0.1:5432\"\n\
                       database = \"app\"\nuser = \"app_user\"\npool_size = 5\n";
        let dir = TestDir::new("legacy-toml");
        let path = dir.write("txn.toml", session);
        let config = TxnConfig::load(&path).unwrap();
        assert_eq!(
            config.route("app", "app_user").unwrap().pool_mode(),
            "transaction"
        );
    }

    #[test]
    fn explicit_non_transaction_toml_is_rejected() {
        let session = "listen = \"127.0.0.1:6432\"\nbackend = \"127.0.0.1:5432\"\n\
                       database = \"app\"\nuser = \"app_user\"\npool_size = 5\n\
                       pool_mode = \"session\"\n";
        let dir = TestDir::new("session-toml");
        let path = dir.write("session.toml", session);
        assert!(TxnConfig::load(&path).is_err());
    }

    #[test]
    fn route_loads_named_host_lists_and_target_defaults() {
        let dir = TestDir::new("route-hosts");
        let path = dir.write(
            "hosts.ini",
            "[pgbouncer]\npool_mode = transaction\n\
             [databases]\napp = host=primary,standby port=5433\n",
        );
        let route = TxnConfig::load(&path)
            .unwrap()
            .route("app", "alice")
            .unwrap();

        assert_eq!(route.host, "primary,standby");
        assert_eq!(
            route.hosts,
            vec![
                BackendHost {
                    host: "primary".to_owned(),
                    port: 5433
                },
                BackendHost {
                    host: "standby".to_owned(),
                    port: 5433
                },
            ]
        );
        assert_eq!(route.load_balance_hosts, LoadBalanceHosts::RoundRobin);
        assert_eq!(route.target_session_attrs, TargetSessionAttrs::Any);
    }

    #[test]
    fn explicit_database_pool_mode_remains_effective_when_global_mode_is_omitted() {
        let dir = TestDir::new("route-mode-override");
        let source = "[databases]\napp = host=127.0.0.1 pool_mode=session\n";
        let path = dir.write("override.ini", source);

        let route = TxnConfig::load(&path)
            .unwrap()
            .route("app", "alice")
            .unwrap();
        assert_eq!(route.pool_mode(), "session");
    }

    #[test]
    fn database_targeting_overrides_global_targeting() {
        let dir = TestDir::new("route-targeting");
        let path = dir.write(
            "target.ini",
            "[pgbouncer]\npool_mode = transaction\ntarget_session_attrs = primary\n\
             load_balance_hosts = disable\n\
             [databases]\nprimary = host=one,two target_session_attrs=read-write\n\
             replica = host=three target_session_attrs=standby load_balance_hosts=round-robin\n",
        );
        let config = TxnConfig::load(&path).unwrap();

        let primary = config.route("primary", "alice").unwrap();
        assert_eq!(primary.target_session_attrs, TargetSessionAttrs::ReadWrite);
        assert_eq!(primary.load_balance_hosts, LoadBalanceHosts::Disable);

        let replica = config.route("replica", "alice").unwrap();
        assert_eq!(replica.target_session_attrs, TargetSessionAttrs::Standby);
        assert_eq!(replica.load_balance_hosts, LoadBalanceHosts::RoundRobin);
    }

    #[test]
    fn hba_trust_rules_match_local_users_and_remote_addresses_in_order() {
        let dir = TestDir::new("hba");
        dir.write("userlist.txt", USERLIST);
        dir.write(
            "auth_hba.conf",
            "# local clients can use the scoped trust role\n\
             local app puser1 trust\n\
             host app puser2 127.0.0.1/32 trust\n\
             host app puser1 127.0.0.1/32 reject\n\
             host all all 0.0.0.0/0 trust\n",
        );
        let path = dir.write(
            "config.ini",
            "[pgbouncer]\nauth_type = hba\nauth_file = userlist.txt\n\
             auth_hba_file = auth_hba.conf\n[databases]\napp = host=127.0.0.1\n",
        );
        let config = TxnConfig::load(&path).unwrap();

        assert!(config.local_trust_allowed("app", "puser1", None));
        assert!(!config.local_trust_allowed("app", "puser2", None));
        assert!(config.local_trust_allowed("app", "puser2", Some("127.0.0.1".parse().unwrap()),));
        assert!(!config.local_trust_allowed("app", "puser1", Some("127.0.0.1".parse().unwrap()),));
    }

    #[test]
    fn reload_refreshes_auth_file_and_hba_rules_together() {
        let dir = TestDir::new("hba-reload");
        dir.write("userlist.txt", "\"alice\" \"old\"\n");
        dir.write("auth_hba.conf", "local app alice trust\n");
        let path = dir.write(
            "config.ini",
            "[pgbouncer]\nauth_type = hba\nauth_file = userlist.txt\n\
             auth_hba_file = auth_hba.conf\n[databases]\napp = host=127.0.0.1\n",
        );
        let config = TxnConfig::load(&path).unwrap();
        assert!(config.local_trust_allowed("app", "alice", None));
        assert_eq!(
            config.passwords.get("alice").map(String::as_str),
            Some("old")
        );

        dir.write("userlist.txt", "\"bob\" \"new\"\n");
        dir.write("auth_hba.conf", "local app bob trust\n");
        let reloaded = config.reload().unwrap();

        assert!(!reloaded.local_trust_allowed("app", "alice", None));
        assert!(reloaded.local_trust_allowed("app", "bob", None));
        assert_eq!(
            reloaded.passwords.get("bob").map(String::as_str),
            Some("new")
        );
    }

    #[test]
    fn reload_rebuilds_and_validates_the_tls_snapshot_before_replacement() {
        let dir = TestDir::new("tls-reload");
        let config_path = dir.write(
            "config.ini",
            "[pgbouncer]\nserver_tls_sslmode = prefer\n\
             [databases]\napp = host=127.0.0.1\n",
        );
        let config = TxnConfig::load(&config_path).unwrap();
        let original = config.route("app", "alice").unwrap();

        dir.write(
            "config.ini",
            "[pgbouncer]\nserver_tls_sslmode = disable\n\
             [databases]\napp = host=127.0.0.1\n",
        );
        let reloaded = config.reload().unwrap();
        let updated = reloaded.route("app", "alice").unwrap();
        assert_ne!(
            original.server_tls.fingerprint(),
            updated.server_tls.fingerprint()
        );
        assert!(!original.same_pool_configuration(&updated));

        dir.write("bad-ca.pem", "not a PEM certificate\n");
        dir.write(
            "config.ini",
            "[pgbouncer]\nserver_tls_ca_file = bad-ca.pem\n\
             [databases]\napp = host=127.0.0.1\n",
        );
        assert!(config.reload().is_err());
        assert_eq!(
            config
                .route("app", "alice")
                .unwrap()
                .server_tls
                .fingerprint(),
            original.server_tls.fingerprint()
        );
    }

    #[test]
    fn transaction_runtime_defaults_include_limits_and_timeouts() {
        let dir = TestDir::new("runtime-defaults");
        let path = dir.write("config.ini", "[databases]\napp = host=127.0.0.1\n");
        let config = TxnConfig::load(&path).unwrap();
        let route = config.route("app", "alice").unwrap();

        assert_eq!(config.max_client_conn().unwrap(), 100);
        assert_eq!(
            config.client_login_timeout().unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(route.pool_mode(), "transaction");
        assert_eq!(route.load_balance_hosts, LoadBalanceHosts::RoundRobin);
        assert_eq!(route.target_session_attrs, TargetSessionAttrs::Any);
        assert_eq!(route.server_login_retry, Duration::from_secs(15));
        assert_eq!(
            route.options.get("server_reset_query").map(String::as_str),
            Some("DISCARD ALL")
        );
        assert_eq!(
            route.options.get("server_check_query").map(String::as_str),
            Some("<empty>")
        );
        assert_eq!(
            route
                .options
                .get("server_connect_timeout")
                .map(String::as_str),
            Some("15")
        );
    }

    #[test]
    fn connection_limits_distinguish_the_login_from_the_backend_user() {
        let dir = TestDir::new("connection-limits");
        let path = dir.write("limits.ini", "\
[pgbouncer]
max_db_connections = 8
max_user_connections = 5
max_user_client_connections = 6
max_db_client_connections = 9
server_lifetime = 15
query_wait_timeout = 20
reserve_pool_timeout = 0.125
[databases]
* = host=localhost max_db_client_connections=2
app = host=localhost user=svc pool_size=3 reserve_pool=2 min_pool_size=1 max_db_connections=0 max_db_client_connections=7 server_lifetime=0 query_wait_timeout=4
[users]
svc = pool_size=0 max_user_connections=4 max_user_client_connections=1 query_wait_timeout=-1
alice = max_user_client_connections=3
");
        let config = TxnConfig::load(&path).unwrap();
        let route = config.route("app", "alice").unwrap();
        assert_eq!(config.client_limits("app", "alice").unwrap(), (7, 3));
        assert_eq!(config.client_limits("app", "bob").unwrap(), (7, 6));
        assert_eq!(config.client_limits("fallback", "bob").unwrap(), (2, 6));
        assert_eq!(config.client_limits("pgbouncer", "bob").unwrap(), (9, 6));
        assert_eq!(route.pool_size, 0);
        assert_eq!(route.limits.max_db_connections, 8);
        assert_eq!(route.limits.max_user_connections, 4);
        assert_eq!(route.limits.min_pool_size, 1);
        assert_eq!(route.limits.reserve_pool_size, 2);
        assert_eq!(
            route.limits.reserve_pool_timeout,
            Duration::from_millis(125)
        );
        assert!(route.limits.forced_user);
        assert_eq!(route.options["server_lifetime"], "15");
        assert_eq!(route.options["query_wait_timeout"], "4");
    }

    #[test]
    fn limit_values_preserve_units_and_reject_invalid_values() {
        for (name, value) in [
            ("max_db_connections", "-1"),
            ("max_user_connections", "0.125"),
            ("query_wait_notify", "0.5"),
            ("dns_zone_check_period", "NaN"),
            ("pool_idle_timeout", "-0.1"),
            ("scram_iterations", "0"),
            ("scram_iterations", "1000001"),
            ("tcp_keepidle", "2147483648"),
            ("server_lifetime", "1e18"),
        ] {
            assert!(
                normalize_limit_setting(name, value).unwrap().is_err(),
                "{name}={value}"
            );
        }
        assert_eq!(
            normalize_limit_setting("cancel_wait_timeout", "0.125")
                .unwrap()
                .unwrap(),
            "0.125"
        );
        assert_eq!(
            normalize_limit_setting("max_client_conn", "0")
                .unwrap()
                .unwrap(),
            "0"
        );
    }

    #[test]
    fn runtime_timeout_settings_accept_fractional_seconds() {
        let dir = TestDir::new("fractional-timeouts");
        let path = dir.write(
            "config.ini",
            "[pgbouncer]\nmax_client_conn = 25\nclient_login_timeout = 0.125\n\
             client_idle_timeout = 1.25\nidle_transaction_timeout = 2.25\n\
             query_timeout = 3.5\ntransaction_timeout = 4.75\n\
             server_connect_timeout = 0.5\nserver_check_delay = 0.25\n\
             [databases]\napp = host=127.0.0.1 query_wait_timeout=0.375 server_lifetime=2.5\n",
        );
        let config = TxnConfig::load(&path).unwrap();
        let route = config.route("app", "alice").unwrap();

        assert_eq!(config.max_client_conn().unwrap(), 25);
        assert_eq!(
            config.client_login_timeout().unwrap(),
            Duration::from_millis(125)
        );
        assert_eq!(
            route
                .options
                .get("server_connect_timeout")
                .map(String::as_str),
            Some("0.5")
        );
        assert_eq!(
            route.options.get("client_idle_timeout").map(String::as_str),
            Some("1.25")
        );
        assert_eq!(
            route
                .options
                .get("idle_transaction_timeout")
                .map(String::as_str),
            Some("2.25")
        );
        assert_eq!(
            route.options.get("query_timeout").map(String::as_str),
            Some("3.5")
        );
        assert_eq!(
            route.options.get("transaction_timeout").map(String::as_str),
            Some("4.75")
        );
        assert_eq!(
            route.options.get("server_check_delay").map(String::as_str),
            Some("0.25")
        );
        assert_eq!(
            route.options.get("query_wait_timeout").map(String::as_str),
            Some("0.375")
        );
        assert_eq!(
            route.options.get("server_lifetime").map(String::as_str),
            Some("2.5")
        );
    }

    #[test]
    fn reload_keeps_settings_that_need_a_restart() {
        let dir = TestDir::new("reload");
        dir.write("userlist.txt", USERLIST);
        let path = dir.write("test.ini", upstream_style_ini());
        let config = TxnConfig::load(&path).unwrap();

        dir.write(
            "test.ini",
            &upstream_style_ini()
                .replace("listen_port = 6667", "listen_port = 6668")
                .replace("pool_mode = statement", "pool_mode = transaction"),
        );
        let reloaded = config.reload().unwrap();

        assert_eq!(reloaded.listen_socket().unwrap().unwrap().port(), 6667);
        assert_eq!(
            reloaded.options.get("pool_mode").map(String::as_str),
            Some("transaction")
        );
    }

    #[test]
    fn debug_output_redacts_passwords() {
        let dir = TestDir::new("redact");
        dir.write("userlist.txt", "\"bouncer\" \"s3cr3t-value\"\n");
        let path = dir.write(
            "test.ini",
            "[pgbouncer]\nauth_file = userlist.txt\n[databases]\n\
             p = host=127.0.0.1 user=bouncer password='db-s3cr3t'\n",
        );
        let config = TxnConfig::load(&path).unwrap();
        let route = config.route("p", "anyone").unwrap();

        let debug = format!("{config:?} {route:?}");

        assert!(!debug.contains("s3cr3t"), "{debug}");
        assert!(debug.contains(REDACTED));
    }

    #[test]
    fn civil_date_matches_known_days() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(-1), (1969, 12, 31));
        assert_eq!(civil_from_days(11_017), (2000, 3, 1));
    }
}
