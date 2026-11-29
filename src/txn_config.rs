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
use std::sync::{Mutex, MutexGuard, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use tokio::sync::Semaphore;

const MAX_INCLUDE_DEPTH: usize = 10;
const DEFAULT_LISTEN_ADDR: &str = "127.0.0.1";
const DEFAULT_LISTEN_PORT: u16 = 6432;
const DEFAULT_UNIX_SOCKET_DIR: &str = "/tmp";
const DEFAULT_UNIX_SOCKET_MODE: u32 = 0o700;
const DEFAULT_POOL_SIZE: usize = 20;
const DEFAULT_POOL_MODE: &str = "session";
const DEFAULT_BACKEND_HOST: &str = "/tmp";
const DEFAULT_BACKEND_PORT: u16 = 5432;
const DEFAULT_SERVER_LOGIN_RETRY: Duration = Duration::from_secs(15);
const POOL_MODES: &[&str] = &["session", "transaction", "statement"];
const PATH_SETTINGS: &[&str] = &["logfile", "pidfile", "auth_file", "unix_socket_dir"];
const CONNECTION_SETTINGS: &[&str] = &["host", "port", "dbname", "user", "password"];
const POOL_SETTINGS: &[&str] = &[
    "application_name",
    "client_encoding",
    "connect_query",
    "datestyle",
    "ignore_startup_parameters",
    "pool_mode",
    "query_wait_timeout",
    "server_check_delay",
    "server_check_query",
    "server_idle_timeout",
    "server_lifetime",
    "server_reset_query",
    "server_reset_query_always",
    "server_tls13_ciphers",
    "server_tls_ca_file",
    "server_tls_cert_file",
    "server_tls_ciphers",
    "server_tls_key_file",
    "server_tls_protocols",
    "server_tls_sslmode",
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
const NO_RELOAD_SETTINGS: &[&str] = &[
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
    pub pool_size: usize,
    /// Minimum time between backend login attempts after a failure.
    pub server_login_retry: Duration,
    pub options: HashMap<String, String>,
}

impl Route {
    /// The effective pool mode. Defaults to `session` as PgBouncer does.
    pub fn pool_mode(&self) -> &str {
        self.options
            .get("pool_mode")
            .map_or(DEFAULT_POOL_MODE, String::as_str)
    }

    /// Returns whether an existing pool can keep its backend and route state.
    /// Pool capacity and client-only settings can change in place. Backend
    /// identity and settings used by the pool require old connections to retire.
    pub fn same_pool_configuration(&self, other: &Self) -> bool {
        fn pool_options(options: &HashMap<String, String>) -> HashMap<&str, &str> {
            options
                .iter()
                .filter(|(key, _)| POOL_SETTINGS.contains(&key.as_str()))
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect()
        }

        self.name == other.name
            && self.host == other.host
            && self.database == other.database
            && self.user == other.user
            && self.password == other.password
            && self.port == other.port
            && pool_options(&self.options) == pool_options(&other.options)
    }
}

impl TxnConfig {
    /// Loads an INI file or an explicit transaction-mode TOML file.
    ///
    /// Relative `logfile`, `pidfile`, `auth_file`, and `unix_socket_dir`
    /// values resolve against the directory that holds the input file.
    pub fn load(path: &Path) -> io::Result<Self> {
        let config_path = std::path::absolute(path)?;
        let source = fs::read_to_string(&config_path).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("could not read {}: {error}", config_path.display()),
            )
        })?;
        let mut config = match detect(&source) {
            Format::Toml(_) => Self::from_transaction_toml(&source)?,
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
        let db = self.databases.get(database).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("no such database: {database}"),
            )
        })?;
        let backend_user = db.get("user").map_or(user, String::as_str);
        let user_settings = self.users.get(backend_user);

        let host = db.get("host").map_or(DEFAULT_BACKEND_HOST, String::as_str);
        if host.contains(',') {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("database {database} lists several hosts; only one is supported"),
            ));
        }
        let port = match db.get("port") {
            Some(value) => parse_port(value, "port")?,
            None => DEFAULT_BACKEND_PORT,
        };
        let pool_size = match user_settings
            .and_then(|settings| settings.get("pool_size"))
            .or_else(|| db.get("pool_size"))
        {
            Some(value) => positive_pool_size(value, "pool_size")?,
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

        Ok(Route {
            name: database.to_owned(),
            host: host.to_owned(),
            database: db.get("dbname").map_or(database, String::as_str).to_owned(),
            user: backend_user.to_owned(),
            password,
            port,
            pool_size,
            server_login_retry,
            options,
        })
    }

    fn default_pool_size(&self) -> io::Result<usize> {
        match self.options.get("default_pool_size") {
            Some(value) => positive_pool_size(value, "default_pool_size"),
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
            if let Some(value) = options.get_mut(*key).filter(|value| !value.is_empty()) {
                *value = resolve(&directory, value)?;
            }
        }
        let passwords = match options.get("auth_file").filter(|value| !value.is_empty()) {
            Some(file) => parse_auth_file(Path::new(file))?,
            None => HashMap::new(),
        };

        Ok(Self {
            options,
            databases: parsed.databases,
            users: parsed.users,
            config_path: PathBuf::new(),
            passwords,
        })
    }

    fn from_transaction_toml(source: &str) -> io::Result<Self> {
        let config: TransactionToml =
            toml::from_str(source).map_err(|error| invalid(error.to_string()))?;
        if config.pool_mode != "transaction" {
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
        if config.pool_size == 0 || config.pool_size > Semaphore::MAX_PERMITS {
            return Err(invalid(
                "pool_size must be positive and within the supported connection limit",
            ));
        }

        let options = settings([
            ("listen_addr", config.listen.ip().to_string()),
            ("listen_port", config.listen.port().to_string()),
            ("pool_mode", "transaction".to_owned()),
            ("auth_type", "trust".to_owned()),
            ("unix_socket_dir", String::new()),
        ]);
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
        })
    }

    fn validate(&self) -> io::Result<()> {
        let listen = self.listen_socket()?;
        self.unix_socket_mode()?;
        self.default_pool_size()?;
        parse_server_login_retry(&self.options)?;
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
                validate_tls_sslmode(name, value).map_err(invalid)?;
            } else {
                validate_tls_sslmode(name, default).map_err(invalid)?;
            }
        }
        for (name, settings) in &self.databases {
            check_settings(&format!("database {name}"), settings)?;
        }
        for (name, settings) in &self.users {
            check_settings(&format!("user {name}"), settings)?;
        }
        Ok(())
    }
}

impl fmt::Debug for TxnConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TxnConfig")
            .field("options", &self.options)
            .field("databases", &redact_sections(&self.databases))
            .field("users", &redact_sections(&self.users))
            .field("config_path", &self.config_path)
            .field("passwords", &self.passwords.keys().collect::<BTreeSet<_>>())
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
    pool_mode: String,
}

enum Format {
    /// A TOML document whose values are all top-level settings.
    Toml(toml::Table),
    /// An INI document. Its sections make it a table-valued TOML document,
    /// or the first line starts a section and TOML parsing fails.
    Ini,
    /// Neither format. The session launcher reports the TOML error.
    Unrecognized,
}

fn detect(source: &str) -> Format {
    match toml::from_str::<toml::Table>(source) {
        Ok(table) if table.values().any(|value| value.is_table()) => Format::Ini,
        Ok(table) => Format::Toml(table),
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

/// Reports whether a configuration file must be served by the transaction
/// runtime. Session-mode TOML without `pool_mode = "transaction"` returns
/// false and keeps the existing launch path.
pub fn is_transaction_config(source: &str) -> bool {
    match detect(source) {
        Format::Toml(table) => {
            table.get("pool_mode").and_then(toml::Value::as_str) == Some("transaction")
        }
        Format::Ini => true,
        Format::Unrecognized => false,
    }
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
                if key == "*" {
                    return Err(config_error(
                        &location,
                        "auto-databases (*) are not supported by this build",
                    ));
                }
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

/// Validates TLS modes supported by this plaintext-only runtime.
/// `require`, `verify-ca`, and `verify-full` would need encryption, so they
/// must never allow a plaintext connection.
pub fn validate_tls_sslmode(name: &str, value: &str) -> Result<String, String> {
    match value {
        "disable" | "allow" | "prefer" => Ok(value.to_owned()),
        "require" | "verify-ca" | "verify-full" => Err(format!(
            "{name}={value} requires TLS, which transaction pooling does not support"
        )),
        _ => Err(format!("invalid {name}: {value}")),
    }
}

fn check_settings(scope: &str, settings: &HashMap<String, String>) -> io::Result<()> {
    if let Some(mode) = settings.get("pool_mode") {
        check_pool_mode(mode).map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    if let Some(port) = settings.get("port") {
        parse_port(port, "port").map_err(|error| invalid(format!("{scope}: {error}")))?;
    }
    if let Some(size) = settings.get("pool_size") {
        positive_pool_size(size, "pool_size")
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

fn positive_pool_size(value: &str, what: &str) -> io::Result<usize> {
    match parse_value::<usize>(value, what)? {
        0 => Err(invalid(format!("{what} must be positive"))),
        size if size > Semaphore::MAX_PERMITS => Err(invalid(format!(
            "{what} exceeds the supported connection limit"
        ))),
        size => Ok(size),
    }
}

fn parse_server_login_retry(options: &HashMap<String, String>) -> io::Result<Duration> {
    let Some(value) = options.get("server_login_retry") else {
        return Ok(DEFAULT_SERVER_LOGIN_RETRY);
    };
    let seconds = value.parse::<f64>().map_err(|_| {
        invalid(format!(
            "server_login_retry must be a non-negative number of seconds: {value}"
        ))
    })?;
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(invalid(format!(
            "server_login_retry must be a non-negative number of seconds: {value}"
        )));
    }
    Duration::try_from_secs_f64(seconds).map_err(|_| {
        invalid(format!(
            "server_login_retry is outside the supported range: {value}"
        ))
    })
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
            "[databases]\np = host=127.0.0.1 nope=1\n",
            "[databases]\npgbouncer = host=127.0.0.1\n",
            "[databases]\n* = host=127.0.0.1\n",
            "[databases]\nq = host=127.0.0.1 pool_size=0\n",
            "[unknown]\nx = y\n",
            "listen_port = 6432\n",
        ];
        for (index, case) in cases.iter().enumerate() {
            let path = dir.write(&format!("bad{index}.ini"), case);
            assert!(TxnConfig::load(&path).is_err(), "case {index} was accepted");
        }

        // A multi-host database loads, and only fails when a client routes to it.
        let path = dir.write("hosts.ini", "[databases]\np = host=a,b\n");
        let config = TxnConfig::load(&path).unwrap();
        assert_eq!(
            config.route("p", "u").unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn tls_modes_that_require_encryption_are_rejected() {
        let dir = TestDir::new("tls-modes");
        let cases = [
            "[pgbouncer]\nserver_tls_sslmode = require\n",
            "[pgbouncer]\nserver_tls_sslmode = verify-ca\n",
            "[pgbouncer]\nserver_tls_sslmode = verify-full\n",
            "[pgbouncer]\nclient_tls_sslmode = require\n",
            "[pgbouncer]\nclient_tls_sslmode = verify-ca\n",
            "[pgbouncer]\nclient_tls_sslmode = verify-full\n",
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

        assert!(is_transaction_config(source));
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
    fn session_toml_keeps_the_existing_launch_path() {
        let session = "listen = \"127.0.0.1:6432\"\nbackend = \"127.0.0.1:5432\"\n\
                       database = \"app\"\nuser = \"app_user\"\npool_size = 5\n";
        assert!(!is_transaction_config(session));
        assert!(!is_transaction_config("listen = \"unterminated\n"));
        assert!(is_transaction_config("[pgbouncer]\nlisten_port = 6432\n"));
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
