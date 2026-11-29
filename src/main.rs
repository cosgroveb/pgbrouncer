mod config;
mod pool;
mod protocol;
mod relay;
mod transaction;
mod txn_config;
mod txn_params;
mod txn_pool;
mod txn_prepared;
mod txn_registry;
mod txn_startup;
mod txn_state;

use std::env;
use std::ffi::OsString;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use config::Config;
use pool::BackendPool;
use tokio::net::{TcpListener, UnixListener};
use tokio::signal::unix::{Signal, SignalKind, signal};
use tokio::task::JoinHandle;
use transaction::{BoxStream, Runtime};
use txn_config::{Level, TxnConfig};
use txn_state::ShutdownMode;

const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(100);
const DRAIN_POLL_INTERVAL: Duration = Duration::from_millis(50);

type Failure = (u8, String);

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, message)) => {
            eprintln!("pgbrouncer: {message}");
            ExitCode::from(code)
        }
    }
}

struct Cli {
    quiet: bool,
    path: PathBuf,
}

enum Invocation {
    Version,
    Help,
    Run(Cli),
}

fn parse_args(arguments: impl IntoIterator<Item = OsString>) -> Result<Invocation, Failure> {
    let mut quiet = false;
    let mut path: Option<PathBuf> = None;
    let mut options_ended = false;
    for argument in arguments {
        if !options_ended {
            match argument.to_str() {
                Some("--") => {
                    options_ended = true;
                    continue;
                }
                Some("--version" | "-V") => return Ok(Invocation::Version),
                Some("--help" | "-h") => return Ok(Invocation::Help),
                Some("--quiet" | "-q") => {
                    quiet = true;
                    continue;
                }
                Some(option) if option.starts_with('-') && option != "-" => {
                    return Err((64, format!("unrecognized option: {option}")));
                }
                _ => {}
            }
        }
        if path.is_some() {
            return Err((64, "accepts one configuration file".to_owned()));
        }
        path = Some(PathBuf::from(argument));
    }

    let Some(path) = path else {
        return Err((64, "usage: pgbrouncer [--quiet] <config>".to_owned()));
    };
    Ok(Invocation::Run(Cli { quiet, path }))
}

fn print_help() {
    println!("pgbrouncer is a connection pooler for PostgreSQL.");
    println!();
    println!("Usage:");
    println!("  pgbrouncer [OPTION]... CONFIG_FILE");
    println!();
    println!("Options:");
    println!("  -q, --quiet    do not echo log lines to standard error");
    println!("  -V, --version  show version, then exit");
    println!("  -h, --help     show this help, then exit");
}

async fn run() -> Result<(), Failure> {
    let cli = match parse_args(env::args_os().skip(1))? {
        Invocation::Version => {
            println!("pgbrouncer {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        Invocation::Help => {
            print_help();
            return Ok(());
        }
        Invocation::Run(cli) => cli,
    };

    let source = fs::read_to_string(&cli.path).map_err(|error| (78, error.to_string()))?;
    if txn_config::is_transaction_config(&source) {
        serve_transactions(cli).await
    } else {
        serve_sessions(&cli.path).await
    }
}

async fn serve_sessions(path: &Path) -> Result<(), Failure> {
    let config = Arc::new(Config::load(path).map_err(|error| (78, error.to_string()))?);
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|error| (71, format!("could not bind listener: {error}")))?;
    let pool = Arc::new(BackendPool::new(config.clone()));

    loop {
        let (stream, _) = listener
            .accept()
            .await
            .map_err(|error| (71, format!("could not accept client: {error}")))?;
        let config = config.clone();
        let pool = pool.clone();
        tokio::spawn(async move {
            relay::handle_client(stream, config, pool).await;
        });
    }
}

async fn serve_transactions(cli: Cli) -> Result<(), Failure> {
    let config = TxnConfig::load(&cli.path).map_err(|error| (78, error.to_string()))?;
    txn_config::configure_log(config.logfile().as_deref(), cli.quiet)
        .map_err(|error| (78, format!("could not open logfile: {error}")))?;
    let endpoints = bind_endpoints(&config).await?;
    let pidfile = config.pidfile();
    let mut signals = Signals::new()
        .map_err(|error| (71, format!("could not install signal handlers: {error}")))?;

    let _pidfile = match pidfile {
        Some(path) => Some(
            PidFile::create(&path)
                .map_err(|error| (73, format!("could not write pidfile: {error}")))?,
        ),
        None => None,
    };

    if let Some(listen) = endpoints.listen {
        txn_config::log(Level::Log, format!("listening on {listen}"));
    }
    let rt = Runtime::new(config);
    let connections = Arc::new(AtomicUsize::new(0));
    let mut listeners = Vec::new();
    if let Some(tcp) = endpoints.tcp {
        listeners.push(spawn_tcp_listener(tcp, rt.clone(), connections.clone()));
    }
    if let Some(endpoint) = endpoints.unix {
        txn_config::log(
            Level::Log,
            format!("listening on unix socket {}", endpoint.path.display()),
        );
        listeners.push(spawn_unix_listener(
            endpoint,
            rt.clone(),
            connections.clone(),
        ));
    }

    let stop = tokio::select! {
        stop = signals.next_stop(&rt) => stop,
        mode = rt.control.shutdown_requested() => match mode {
            ShutdownMode::Immediate => Stop::Immediate,
            _ => Stop::Admin,
        },
    };
    stop_listeners(&mut listeners).await;

    if !matches!(stop, Stop::Immediate) {
        txn_config::log(Level::Log, "shutting down: waiting for connections to end");
        tokio::select! {
            () = drained(&rt, &connections, &stop) => {}
            _ = signals.next_stop(&rt) => {
                txn_config::log(Level::Log, "second stop request: exiting now");
            }
        }
    }
    txn_config::log(Level::Log, "shutdown complete");
    Ok(())
}

struct BoundEndpoints {
    listen: Option<std::net::SocketAddr>,
    tcp: Option<TcpListener>,
    unix: Option<UnixEndpoint>,
}

async fn bind_endpoints(config: &TxnConfig) -> Result<BoundEndpoints, Failure> {
    let listen = config
        .listen_socket()
        .map_err(|error| (78, error.to_string()))?;
    let listen_port = config
        .listen_port()
        .map_err(|error| (78, error.to_string()))?;
    let unix_dir = config.unix_socket_dir();
    let unix_mode = config
        .unix_socket_mode()
        .map_err(|error| (78, error.to_string()))?;

    if listen.is_none() && unix_dir.is_none() {
        return Err((78, "no TCP or Unix listener is configured".to_owned()));
    }

    let tcp = match listen {
        Some(address) => Some(
            TcpListener::bind(address)
                .await
                .map_err(|error| (71, format!("could not bind listener {address}: {error}")))?,
        ),
        None => None,
    };
    let unix = match unix_dir {
        Some(directory) => Some(
            UnixEndpoint::bind(&directory, listen_port, unix_mode)
                .await
                .map_err(|error| (71, format!("could not bind unix socket: {error}")))?,
        ),
        None => None,
    };
    Ok(BoundEndpoints { listen, tcp, unix })
}

/// Why the listeners stopped.
enum Stop {
    /// SIGINT or SIGTERM. Stop accepting, then wait for connections to end.
    Graceful,
    /// SIGQUIT, or SHUTDOWN IMMEDIATE. Exit now.
    Immediate,
    /// Admin SHUTDOWN. The control module reports when the drain is complete.
    Admin,
}

async fn drained(rt: &Runtime, connections: &AtomicUsize, stop: &Stop) {
    match stop {
        Stop::Admin => {
            rt.control.shutdown_complete().await;
        }
        _ => wait_until_idle(connections).await,
    }
}

async fn wait_until_idle(connections: &AtomicUsize) {
    while connections.load(Ordering::Acquire) > 0 {
        tokio::time::sleep(DRAIN_POLL_INTERVAL).await;
    }
}

struct Signals {
    hangup: Signal,
    interrupt: Signal,
    terminate: Signal,
    quit: Signal,
}

impl Signals {
    fn new() -> io::Result<Self> {
        Ok(Self {
            hangup: signal(SignalKind::hangup())?,
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            quit: signal(SignalKind::quit())?,
        })
    }

    /// Waits for a stop request. SIGHUP reloads the configuration and keeps waiting.
    async fn next_stop(&mut self, runtime: &Runtime) -> Stop {
        loop {
            tokio::select! {
                _ = self.hangup.recv() => reload(runtime),
                _ = self.quit.recv() => return Stop::Immediate,
                _ = self.interrupt.recv() => return Stop::Graceful,
                _ = self.terminate.recv() => return Stop::Graceful,
            }
        }
    }
}

fn reload(runtime: &Runtime) {
    match runtime.reload_config() {
        Ok(()) => txn_config::log(Level::Log, "configuration reloaded"),
        Err(error) => txn_config::log(
            Level::Error,
            format!("configuration reload failed: {error}"),
        ),
    }
}

/// Counts live client connections so that a graceful stop can wait for them.
struct ConnectionGuard(Arc<AtomicUsize>);

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn start_client(
    socket: BoxStream,
    local_peer: Option<u32>,
    rt: &Arc<Runtime>,
    connections: &Arc<AtomicUsize>,
) {
    connections.fetch_add(1, Ordering::AcqRel);
    let guard = ConnectionGuard(connections.clone());
    let rt = rt.clone();
    tokio::spawn(async move {
        let _guard = guard;
        if let Err(error) = transaction::serve(socket, rt, local_peer).await {
            txn_config::log(
                Level::Warning,
                format!("client connection ended with an error: {error}"),
            );
        }
    });
}

fn spawn_tcp_listener(
    listener: TcpListener,
    rt: Arc<Runtime>,
    connections: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, _)) => {
                    let _ = stream.set_nodelay(true);
                    start_client(Box::new(stream), None, &rt, &connections);
                }
                Err(error) => {
                    txn_config::log(Level::Error, format!("could not accept client: {error}"));
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                }
            }
        }
    })
}

fn spawn_unix_listener(
    endpoint: UnixEndpoint,
    rt: Arc<Runtime>,
    connections: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match endpoint.listener.accept().await {
                Ok((stream, _)) => match stream.peer_cred() {
                    Ok(credentials) if credentials.uid() == endpoint.owner_uid => {
                        let uid = credentials.uid();
                        start_client(Box::new(stream), Some(uid), &rt, &connections);
                    }
                    Ok(credentials) => txn_config::log(
                        Level::Warning,
                        format!(
                            "rejected unix socket connection from uid {}",
                            credentials.uid()
                        ),
                    ),
                    Err(error) => txn_config::log(
                        Level::Warning,
                        format!("rejected unix socket connection: {error}"),
                    ),
                },
                Err(error) => {
                    txn_config::log(
                        Level::Error,
                        format!("could not accept unix socket client: {error}"),
                    );
                    tokio::time::sleep(ACCEPT_RETRY_DELAY).await;
                }
            }
        }
    })
}

/// A Unix listener and the socket file it owns. Dropping it removes the file.
struct UnixEndpoint {
    listener: UnixListener,
    path: PathBuf,
    owner_uid: u32,
}

impl UnixEndpoint {
    async fn bind(directory: &Path, port: u16, mode: u32) -> io::Result<Self> {
        let path = directory.join(format!(".s.PGSQL.{port}"));
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                match tokio::time::timeout(
                    Duration::from_millis(250),
                    tokio::net::UnixStream::connect(&path),
                )
                .await
                {
                    Ok(Ok(_)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AddrInUse,
                            format!("{} is an active unix socket", path.display()),
                        ));
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        let current = fs::symlink_metadata(&path)?;
                        if current.dev() != metadata.dev() || current.ino() != metadata.ino() {
                            return Err(io::Error::new(
                                io::ErrorKind::AddrInUse,
                                format!(
                                    "{} changed while checking the unix socket",
                                    path.display()
                                ),
                            ));
                        }
                        fs::remove_file(&path)?;
                    }
                    Ok(Err(error)) if error.kind() == io::ErrorKind::NotFound => {}
                    Ok(Err(error)) => return Err(error),
                    Err(_) => {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            format!("timed out checking unix socket {}", path.display()),
                        ));
                    }
                }
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let listener = UnixListener::bind(&path)?;
        let mut endpoint = Self {
            listener,
            path,
            owner_uid: 0,
        };
        fs::set_permissions(&endpoint.path, Permissions::from_mode(mode))?;
        endpoint.owner_uid = fs::metadata(&endpoint.path)?.uid();
        Ok(endpoint)
    }
}

impl Drop for UnixEndpoint {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// A pidfile that is removed when the process stops.
struct PidFile(PathBuf);

impl PidFile {
    fn create(path: &Path) -> io::Result<Self> {
        let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
        if let Err(error) = writeln!(file, "{}", std::process::id()) {
            let _ = fs::remove_file(path);
            return Err(error);
        }
        Ok(Self(path.to_path_buf()))
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Stops the accept loops and waits until each has dropped its listener.
/// Dropping a listener also removes its Unix socket file.
async fn stop_listeners(listeners: &mut Vec<JoinHandle<()>>) {
    for listener in listeners.drain(..) {
        listener.abort();
        let _ = listener.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("pgbrouncer-main-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn arguments(list: &[&str]) -> Vec<OsString> {
        list.iter().map(OsString::from).collect()
    }

    #[test]
    fn parse_args_accepts_quiet_and_one_config_path() {
        let Invocation::Run(cli) = parse_args(arguments(&["--quiet", "pgbrouncer.ini"])).unwrap()
        else {
            panic!("expected a run");
        };
        assert!(cli.quiet);
        assert_eq!(cli.path, Path::new("pgbrouncer.ini"));

        assert!(parse_args(arguments(&["a.ini", "b.ini"])).is_err());
        assert!(parse_args(arguments(&["--bogus", "a.ini"])).is_err());
        assert!(parse_args(arguments(&[])).is_err());
        assert!(matches!(
            parse_args(arguments(&["-V"])).unwrap(),
            Invocation::Version
        ));
    }

    #[test]
    fn dispatches_session_toml_and_transaction_toml_or_ini() {
        let session = "listen = \"127.0.0.1:6432\"\n";
        let transaction = "pool_mode = \"transaction\"\n";
        let ini = "[pgbouncer]\npool_mode = transaction\n";

        assert!(!txn_config::is_transaction_config(session));
        assert!(txn_config::is_transaction_config(transaction));
        assert!(txn_config::is_transaction_config(ini));
    }

    #[tokio::test]
    async fn unix_endpoint_owns_a_private_socket_file() {
        let dir = test_dir("owned");
        let path = dir.join(".s.PGSQL.6999");
        {
            let endpoint = UnixEndpoint::bind(&dir, 6999, 0o700).await.unwrap();
            let metadata = fs::metadata(&path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
            assert_eq!(endpoint.owner_uid, metadata.uid());

            let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
            let (server, _) = endpoint.listener.accept().await.unwrap();
            assert_eq!(server.peer_cred().unwrap().uid(), endpoint.owner_uid);
        }
        assert!(!path.exists(), "dropping the endpoint must remove its file");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_replaces_a_stale_socket_and_refuses_other_files() {
        let dir = test_dir("stale");
        let stale = dir.join(".s.PGSQL.6998");
        drop(std::os::unix::net::UnixListener::bind(&stale).unwrap());
        assert!(stale.exists(), "a dropped listener leaves its file behind");

        let endpoint = UnixEndpoint::bind(&dir, 6998, 0o700).await.unwrap();
        drop(endpoint);

        let plain = dir.join(".s.PGSQL.6997");
        fs::write(&plain, b"not a socket").unwrap();
        let error = UnixEndpoint::bind(&dir, 6997, 0o700).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(plain.exists(), "a regular file must not be removed");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_keeps_a_live_socket_file() {
        let dir = test_dir("live");
        let path = dir.join(".s.PGSQL.6996");
        let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();

        let error = UnixEndpoint::bind(&dir, 6996, 0o700).await.err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(path.exists(), "a live socket must not be removed");

        let client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (probe, _) = listener.accept().unwrap();
        let (connected, _) = listener.accept().unwrap();
        drop((probe, connected, client));
        drop(listener);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn empty_ini_listen_addr_binds_only_the_unix_socket() {
        let dir = test_dir("unix-only");
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();
        drop(probe);

        let config_path = dir.join("pgbrouncer.ini");
        let source = format!(
            "[pgbouncer]\nlisten_addr =\nlisten_port = {port}\nunix_socket_dir = {}\n\
             unix_socket_mode = 0700\npool_mode = transaction\nauth_type = trust\n\
             [databases]\napp = host=127.0.0.1 port=5432 dbname=app user=app_user\n",
            dir.display()
        );
        fs::write(&config_path, &source).unwrap();
        assert!(txn_config::is_transaction_config(&source));

        let config = TxnConfig::load(&config_path).unwrap();
        assert_eq!(config.listen_socket().unwrap(), None);
        let endpoints = bind_endpoints(&config).await.unwrap();
        assert!(endpoints.tcp.is_none());
        assert!(endpoints.unix.is_some());
        assert!(dir.join(format!(".s.PGSQL.{port}")).exists());

        let tcp = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        drop(tcp);
        drop(endpoints);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn pidfile_is_exclusive_and_removed_on_drop() {
        let dir = test_dir("pidfile");
        let path = dir.join("pgbrouncer.pid");
        let pidfile = PidFile::create(&path).unwrap();
        assert!(PidFile::create(&path).is_err());
        drop(pidfile);
        assert!(!path.exists());
    }
}
