mod protocol;
mod tcp_socket_options;
mod transaction;
mod txn_cancel;
mod txn_capacity;
mod txn_config;
mod txn_dns;
mod txn_params;
mod txn_pool;
mod txn_prepared;
mod txn_registry;
mod txn_startup;
mod txn_state;
pub mod txn_tls;

use std::env;
use std::ffi::{CString, OsString};
use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write};
use std::mem::MaybeUninit;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, chown};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tcp_socket_options::TcpSocketOptions;
use tokio::net::{TcpListener, TcpSocket, TcpStream, UnixListener, UnixSocket};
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
    serve_transactions(cli).await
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
    rt.start_maintenance();
    let connections = Arc::new(AtomicUsize::new(0));
    let admin_only = Arc::new(AtomicBool::new(false));
    let mut listeners = ListenerTasks::default();
    if let Some(tcp) = endpoints.tcp {
        let tcp = Arc::new(tcp);
        rt.set_tcp_listener(&tcp);
        listeners.tcp = Some(spawn_tcp_listener(tcp, rt.clone(), connections.clone()));
    }
    if let Some(endpoint) = endpoints.unix {
        txn_config::log(
            Level::Log,
            format!(
                "listening on unix socket {}",
                endpoint.socket_path.path.display()
            ),
        );
        listeners.unix = Some(spawn_unix_listener(
            endpoint,
            rt.clone(),
            connections.clone(),
            admin_only.clone(),
        ));
    }

    let initial_stop = tokio::select! {
        mode = signals.wait_for_shutdown(&rt) => InitialStop::Signal(mode),
        mode = rt.control.shutdown_requested() => InitialStop::Admin(mode),
    };
    let mode = match initial_stop {
        InitialStop::Admin(mode) => mode,
        InitialStop::Signal(requested) => {
            let mode = shutdown_mode_after_signal(
                requested,
                rt.control.shutdown_mode() != ShutdownMode::None,
            );
            if mode == ShutdownMode::Immediate && requested != ShutdownMode::Immediate {
                txn_config::log(Level::Log, "second stop request: exiting now");
            }
            rt.control.begin_shutdown(mode);
            mode
        }
    };

    if mode == ShutdownMode::WaitForServers {
        rt.registry.pause(None);
    }

    admin_only.store(true, Ordering::Release);
    listeners.stop_tcp().await;

    if mode != ShutdownMode::Immediate {
        txn_config::log(Level::Log, "shutting down: waiting for connections to end");
        drain(&rt, &connections, &mut signals).await;
    }
    let wait_for_clients = rt.control.shutdown_mode() == ShutdownMode::WaitForClients;
    listeners.stop_all().await;
    if wait_for_clients {
        wait_until_idle(&connections).await;
    }
    txn_config::log(Level::Log, "shutdown complete");
    Ok(())
}

struct BoundEndpoints {
    listen: Option<std::net::SocketAddr>,
    tcp: Option<TcpListener>,
    unix: Option<UnixEndpoint>,
}

enum InitialStop {
    Signal(ShutdownMode),
    Admin(ShutdownMode),
}

async fn bind_endpoints(config: &TxnConfig) -> Result<BoundEndpoints, Failure> {
    let listen = config
        .listen_socket()
        .map_err(|error| (78, error.to_string()))?;
    let listen_port = config
        .listen_port()
        .map_err(|error| (78, error.to_string()))?;
    let listen_backlog = config
        .listen_backlog()
        .map_err(|error| (78, error.to_string()))?;
    let unix_dir = config.unix_socket_dir();
    let unix_mode = config
        .unix_socket_mode()
        .map_err(|error| (78, error.to_string()))?;
    let unix_group = config
        .options
        .get("unix_socket_group")
        .map(String::as_str)
        .filter(|group| !group.is_empty());

    if listen.is_none() && unix_dir.is_none() {
        return Err((78, "no TCP or Unix listener is configured".to_owned()));
    }

    let tcp = match listen {
        Some(address) => Some(
            bind_tcp(
                address,
                config.so_reuseport(),
                &TcpSocketOptions::from_options(&config.options)
                    .map_err(|error| (78, error.to_string()))?,
                listen_backlog,
            )
            .await
            .map_err(|error| (71, format!("could not bind listener {address}: {error}")))?,
        ),
        None => None,
    };
    let unix = match unix_dir {
        Some(directory) => Some(
            UnixEndpoint::bind_with_backlog(
                &directory,
                listen_port,
                unix_mode,
                unix_group,
                listen_backlog,
            )
            .await
            .map_err(|error| (71, format!("could not bind unix socket: {error}")))?,
        ),
        None => None,
    };
    Ok(BoundEndpoints { listen, tcp, unix })
}

async fn bind_tcp(
    address: SocketAddr,
    reuse_port: bool,
    options: &TcpSocketOptions,
    backlog: u32,
) -> io::Result<TcpListener> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    if reuse_port {
        #[cfg(target_os = "linux")]
        socket.set_reuseport(true)?;
        #[cfg(not(target_os = "linux"))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "so_reuseport is only supported on Linux",
        ));
    }
    socket.bind(address)?;
    let listener = socket.listen(backlog)?;
    if let Err(error) = options.apply_listener(&listener) {
        txn_config::log(
            Level::Warning,
            format!("could not set TCP_DEFER_ACCEPT on {address}: {error}"),
        );
    }
    Ok(listener)
}

struct Signals {
    hangup: Signal,
    interrupt: Signal,
    terminate: Signal,
    quit: Signal,
    user1: Signal,
    user2: Signal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SignalAction {
    Reload,
    Pause,
    Resume,
    Shutdown(ShutdownMode),
}

#[derive(Clone, Copy)]
enum ReceivedSignal {
    Hangup,
    User1,
    User2,
    Quit,
    Interrupt,
    Terminate,
}

fn action_for_signal(signal: ReceivedSignal) -> SignalAction {
    match signal {
        ReceivedSignal::Hangup => SignalAction::Reload,
        ReceivedSignal::User1 => SignalAction::Pause,
        ReceivedSignal::User2 => SignalAction::Resume,
        ReceivedSignal::Quit => SignalAction::Shutdown(ShutdownMode::Immediate),
        ReceivedSignal::Interrupt => SignalAction::Shutdown(ShutdownMode::WaitForServers),
        ReceivedSignal::Terminate => SignalAction::Shutdown(ShutdownMode::WaitForClients),
    }
}

fn shutdown_mode_after_signal(requested: ShutdownMode, shutdown_started: bool) -> ShutdownMode {
    if shutdown_started {
        ShutdownMode::Immediate
    } else {
        requested
    }
}

impl Signals {
    fn new() -> io::Result<Self> {
        Ok(Self {
            hangup: signal(SignalKind::hangup())?,
            interrupt: signal(SignalKind::interrupt())?,
            terminate: signal(SignalKind::terminate())?,
            quit: signal(SignalKind::quit())?,
            user1: signal(SignalKind::user_defined1())?,
            user2: signal(SignalKind::user_defined2())?,
        })
    }

    async fn next_action(&mut self) -> SignalAction {
        tokio::select! {
            _ = self.hangup.recv() => action_for_signal(ReceivedSignal::Hangup),
            _ = self.user1.recv() => action_for_signal(ReceivedSignal::User1),
            _ = self.user2.recv() => action_for_signal(ReceivedSignal::User2),
            _ = self.quit.recv() => action_for_signal(ReceivedSignal::Quit),
            _ = self.interrupt.recv() => action_for_signal(ReceivedSignal::Interrupt),
            _ = self.terminate.recv() => action_for_signal(ReceivedSignal::Terminate),
        }
    }

    async fn wait_for_shutdown(&mut self, runtime: &Arc<Runtime>) -> ShutdownMode {
        loop {
            match self.next_action().await {
                SignalAction::Shutdown(mode) => return mode,
                action => handle_non_stop_signal(action, runtime),
            }
        }
    }
}

async fn drain(rt: &Arc<Runtime>, connections: &AtomicUsize, signals: &mut Signals) {
    let mut shutdown_complete = false;
    let mut servers_closed = false;
    loop {
        let mode = rt.control.shutdown_mode();
        if mode == ShutdownMode::Immediate {
            return;
        }
        if mode == ShutdownMode::WaitForClients && connections.load(Ordering::Acquire) == 0 {
            return;
        }

        if mode == ShutdownMode::WaitForServers {
            if shutdown_complete && servers_closed {
                return;
            }
            tokio::select! {
                completed = rt.control.shutdown_complete(), if !shutdown_complete => {
                    if completed == ShutdownMode::Immediate {
                        return;
                    }
                    shutdown_complete = completed == ShutdownMode::WaitForServers;
                }
                () = rt.wait_pause_pools(None), if !servers_closed => {
                    servers_closed = true;
                }
                action = signals.next_action() => {
                    if handle_drain_signal(action, rt) {
                        return;
                    }
                }
            }
        } else {
            tokio::select! {
                () = tokio::time::sleep(DRAIN_POLL_INTERVAL) => {}
                action = signals.next_action() => {
                    if handle_drain_signal(action, rt) {
                        return;
                    }
                }
            }
        }
    }
}

async fn wait_until_idle(connections: &AtomicUsize) {
    while connections.load(Ordering::Acquire) > 0 {
        tokio::time::sleep(DRAIN_POLL_INTERVAL).await;
    }
}

fn handle_drain_signal(action: SignalAction, rt: &Arc<Runtime>) -> bool {
    match action {
        SignalAction::Shutdown(requested) => {
            let mode = shutdown_mode_after_signal(requested, true);
            if requested == ShutdownMode::Immediate {
                txn_config::log(Level::Log, "immediate stop request: exiting now");
            } else {
                txn_config::log(Level::Log, "second stop request: exiting now");
            }
            rt.control.begin_shutdown(mode);
            true
        }
        SignalAction::Resume => {
            txn_config::log(Level::Log, "got SIGUSR2 while shutting down, ignoring");
            false
        }
        action => {
            handle_non_stop_signal(action, rt);
            false
        }
    }
}

fn handle_non_stop_signal(action: SignalAction, runtime: &Arc<Runtime>) {
    match action {
        SignalAction::Reload => reload(runtime),
        SignalAction::Pause => match runtime.begin_pause_pools(None) {
            Ok(()) => {
                txn_config::log(Level::Log, "pausing pools");
                let runtime = runtime.clone();
                tokio::spawn(async move {
                    runtime.wait_pause_pools(None).await;
                    txn_config::log(Level::Log, "all pools are paused");
                });
            }
            Err(error) => txn_config::log(Level::Error, format!("could not pause pools: {error}")),
        },
        SignalAction::Resume => match runtime.resume_pools(None) {
            Ok(()) => txn_config::log(Level::Log, "resuming pools"),
            Err(error) => txn_config::log(Level::Error, format!("could not resume pools: {error}")),
        },
        SignalAction::Shutdown(_) => unreachable!("shutdown signals use a separate path"),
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
    peer_addr: Option<SocketAddr>,
    admin_only: bool,
    accepted_at: Instant,
    rt: &Arc<Runtime>,
    connections: &Arc<AtomicUsize>,
) {
    connections.fetch_add(1, Ordering::AcqRel);
    let guard = ConnectionGuard(connections.clone());
    let rt = rt.clone();
    tokio::spawn(async move {
        let _guard = guard;
        if let Err(error) =
            transaction::serve(socket, rt, local_peer, admin_only, accepted_at, peer_addr).await
        {
            txn_config::log(
                Level::Warning,
                format!("client connection ended with an error: {error}"),
            );
        }
    });
}

fn configure_accepted_tcp_stream(stream: &TcpStream, rt: &Runtime) -> io::Result<()> {
    let config = rt
        .config
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    TcpSocketOptions::from_options(&config.options)?.apply_stream(stream)
}

fn spawn_tcp_listener(
    listener: Arc<TcpListener>,
    rt: Arc<Runtime>,
    connections: Arc<AtomicUsize>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((stream, peer_addr)) => {
                    let accepted_at = Instant::now();
                    let _ = stream.set_nodelay(true);
                    if let Err(error) = configure_accepted_tcp_stream(&stream, &rt) {
                        txn_config::log(
                            Level::Warning,
                            format!("could not configure accepted TCP client: {error}"),
                        );
                        continue;
                    }
                    start_client(
                        Box::new(stream),
                        None,
                        Some(peer_addr),
                        false,
                        accepted_at,
                        &rt,
                        &connections,
                    );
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
    admin_only: Arc<AtomicBool>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let UnixEndpoint {
            listener,
            socket_path,
        } = endpoint;
        let _socket_path = socket_path;
        loop {
            match listener.accept().await {
                Ok((stream, _)) => match stream.peer_cred() {
                    Ok(credentials) => {
                        let accepted_at = Instant::now();
                        start_client(
                            Box::new(stream),
                            Some(credentials.uid()),
                            None,
                            admin_only.load(Ordering::Acquire),
                            accepted_at,
                            &rt,
                            &connections,
                        );
                    }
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

/// A Unix listener that owns the socket inode it created in its instance directory.
struct UnixEndpoint {
    listener: UnixListener,
    socket_path: UnixSocketPath,
}

struct UnixSocketPath {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl UnixEndpoint {
    #[cfg(test)]
    async fn bind(directory: &Path, port: u16, mode: u32, group: Option<&str>) -> io::Result<Self> {
        Self::bind_with_backlog(directory, port, mode, group, 128).await
    }

    async fn bind_with_backlog(
        directory: &Path,
        port: u16,
        mode: u32,
        group: Option<&str>,
        backlog: u32,
    ) -> io::Result<Self> {
        let directory = fs::canonicalize(directory)?;
        let path = directory.join(format!(".s.PGSQL.{port}"));
        match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() => {
                return Err(io::Error::new(
                    io::ErrorKind::AddrInUse,
                    format!(
                        "{} is an existing unix socket; use a distinct unix_socket_dir for each instance",
                        path.display()
                    ),
                ));
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("{} already exists and is not a socket", path.display()),
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }

        let (socket, socket_path) = bind_unix_socket(&path, mode, group)?;
        let listener = socket.listen(backlog)?;
        Ok(Self {
            listener,
            socket_path,
        })
    }
}

fn bind_unix_socket(
    path: &Path,
    mode: u32,
    group: Option<&str>,
) -> io::Result<(UnixSocket, UnixSocketPath)> {
    let socket = UnixSocket::new_stream()?;
    socket.bind(path)?;
    let metadata = fs::symlink_metadata(path)?;
    let socket_path = UnixSocketPath {
        path: path.to_path_buf(),
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    if let Some(group) = group {
        set_socket_group(&socket_path.path, group)?;
    }
    fs::set_permissions(&socket_path.path, Permissions::from_mode(mode))?;
    Ok((socket, socket_path))
}

impl Drop for UnixSocketPath {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|current| {
            current.file_type().is_socket()
                && current.dev() == self.device
                && current.ino() == self.inode
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn set_socket_group(path: &Path, name: &str) -> io::Result<()> {
    let gid = resolve_group_id(name).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("could not resolve unix_socket_group {name}: {error}"),
        )
    })?;
    chown(path, None, Some(gid)).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "could not set unix_socket_group {name} on {}: {error}",
                path.display()
            ),
        )
    })
}

fn resolve_group_id(name: &str) -> io::Result<u32> {
    let name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "group name contains NUL"))?;
    let mut buffer = vec![0; 1024];
    loop {
        let mut entry = MaybeUninit::<libc::group>::uninit();
        let mut result = ptr::null_mut();
        let status = unsafe {
            libc::getgrnam_r(
                name.as_ptr(),
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast::<libc::c_char>(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE {
            let Some(next_size) = buffer.len().checked_mul(2) else {
                return Err(io::Error::other("group lookup buffer size overflow"));
            };
            buffer.resize(next_size, 0);
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if result.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("group {name:?} does not exist"),
            ));
        }
        let entry = unsafe { entry.assume_init() };
        return Ok(entry.gr_gid);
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

#[derive(Default)]
struct ListenerTasks {
    tcp: Option<JoinHandle<()>>,
    unix: Option<JoinHandle<()>>,
}

impl ListenerTasks {
    async fn stop_tcp(&mut self) {
        if let Some(listener) = self.tcp.take() {
            listener.abort();
            let _ = listener.await;
        }
    }

    async fn stop_all(&mut self) {
        self.stop_tcp().await;
        if let Some(listener) = self.unix.take() {
            listener.abort();
            let _ = listener.await;
        }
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

    fn group_name_for(gid: u32) -> String {
        fs::read_to_string("/etc/group")
            .unwrap()
            .lines()
            .find_map(|line| {
                let mut fields = line.split(':');
                let name = fields.next()?;
                fields.next()?;
                (fields.next()?.parse::<u32>().ok() == Some(gid)).then(|| name.to_owned())
            })
            .unwrap_or_else(|| panic!("group id {gid} is absent from /etc/group"))
    }

    #[tokio::test(flavor = "current_thread")]
    async fn unix_socket_is_not_connectable_until_listen_under_umask_zero() {
        const CHILD_MARKER: &str = "PGBROUNCER_TEST_UMASK_CHILD";
        if env::var_os(CHILD_MARKER).is_some() {
            let dir = test_dir("umask-child");
            let path = dir.join("socket");
            unsafe {
                libc::umask(0);
            }
            let (socket, socket_path) = bind_unix_socket(&path, 0o777, None).unwrap();
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o777);

            let unchanged_umask = unsafe { libc::umask(0) };
            unsafe {
                libc::umask(unchanged_umask);
            }
            assert_eq!(
                unchanged_umask, 0,
                "binding must preserve the process umask"
            );

            let error = std::os::unix::net::UnixStream::connect(&path).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);

            let listener = socket.listen(128).unwrap();
            let client = tokio::net::UnixStream::connect(&path).await.unwrap();
            let (server, _) = listener.accept().await.unwrap();
            drop((client, server, listener, socket_path));
            assert!(
                !path.exists(),
                "dropping the socket owner must remove its inode"
            );
            fs::remove_dir_all(&dir).unwrap();
            return;
        }

        let status = std::process::Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::unix_socket_is_not_connectable_until_listen_under_umask_zero",
            ])
            .env(CHILD_MARKER, "1")
            .status()
            .unwrap();
        assert!(status.success(), "the umask test subprocess failed");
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
    fn process_signals_map_to_upstream_pooler_actions() {
        assert_eq!(
            action_for_signal(ReceivedSignal::Hangup),
            SignalAction::Reload
        );
        assert_eq!(
            action_for_signal(ReceivedSignal::Terminate),
            SignalAction::Shutdown(ShutdownMode::WaitForClients)
        );
        assert_eq!(
            action_for_signal(ReceivedSignal::Interrupt),
            SignalAction::Shutdown(ShutdownMode::WaitForServers)
        );
        assert_eq!(
            action_for_signal(ReceivedSignal::Quit),
            SignalAction::Shutdown(ShutdownMode::Immediate)
        );
        assert_eq!(
            action_for_signal(ReceivedSignal::User1),
            SignalAction::Pause
        );
        assert_eq!(
            action_for_signal(ReceivedSignal::User2),
            SignalAction::Resume
        );

        assert_eq!(
            shutdown_mode_after_signal(ShutdownMode::WaitForClients, true),
            ShutdownMode::Immediate
        );
        assert_eq!(
            shutdown_mode_after_signal(ShutdownMode::WaitForServers, true),
            ShutdownMode::Immediate
        );
        assert_eq!(
            shutdown_mode_after_signal(ShutdownMode::WaitForClients, false),
            ShutdownMode::WaitForClients
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn process_signal_handlers_receive_each_supported_signal() {
        let mut signals = Signals::new().unwrap();
        let pid = std::process::id().to_string();
        for (name, expected) in [
            ("HUP", SignalAction::Reload),
            ("TERM", SignalAction::Shutdown(ShutdownMode::WaitForClients)),
            ("INT", SignalAction::Shutdown(ShutdownMode::WaitForServers)),
            ("QUIT", SignalAction::Shutdown(ShutdownMode::Immediate)),
            ("USR1", SignalAction::Pause),
            ("USR2", SignalAction::Resume),
        ] {
            let status = std::process::Command::new("kill")
                .args(["-s", name, &pid])
                .status()
                .unwrap();
            assert!(status.success(), "kill could not send SIG{name}");
            let observed = tokio::time::timeout(Duration::from_secs(1), signals.next_action())
                .await
                .expect("signal was not received");
            assert_eq!(observed, expected, "SIG{name} mapped to the wrong action");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn so_reuseport_allows_two_instances_on_one_tcp_address() {
        let options = TcpSocketOptions::from_options(&std::collections::HashMap::new()).unwrap();
        let old = bind_tcp("127.0.0.1:0".parse().unwrap(), true, &options, 128)
            .await
            .unwrap();
        let address = old.local_addr().unwrap();
        let new = bind_tcp(address, true, &options, 128).await.unwrap();
        assert_eq!(old.local_addr().unwrap(), address);
        assert_eq!(new.local_addr().unwrap(), address);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_listener_applies_defer_accept_from_config_and_reconfiguration() {
        let dir = test_dir("tcp-defer-accept");
        let options = TcpSocketOptions::from_options(&std::collections::HashMap::new()).unwrap();
        let reservation = bind_tcp("127.0.0.1:0".parse().unwrap(), true, &options, 128)
            .await
            .unwrap();
        let port = reservation.local_addr().unwrap().port();
        let config_path = dir.join("pgbrouncer.ini");
        fs::write(
            &config_path,
            format!(
                "[pgbouncer]\nlisten_addr = 127.0.0.1\nlisten_port = {port}\n\
                 so_reuseport = 1\nunix_socket_dir =\ntcp_defer_accept = 1\n\
                 pool_mode = transaction\nauth_type = trust\n\
                 [databases]\napp = host=127.0.0.1 port=5432 dbname=app user=app_user\n"
            ),
        )
        .unwrap();
        let config = TxnConfig::load(&config_path).unwrap();
        let endpoints = bind_endpoints(&config).await.unwrap();
        let listener = Arc::new(endpoints.tcp.unwrap());
        drop(reservation);
        let runtime = Runtime::new(config);
        runtime.set_tcp_listener(&listener);
        assert!(
            get_listener_socket_option(&listener, libc::TCP_DEFER_ACCEPT) >= 45,
            "Linux must apply at least the configured 45-second defer interval"
        );

        runtime
            .config
            .write()
            .unwrap()
            .options
            .insert("tcp_defer_accept".to_owned(), "0".to_owned());
        runtime.apply_tcp_listener_options();
        assert_eq!(
            get_listener_socket_option(&listener, libc::TCP_DEFER_ACCEPT),
            0
        );

        let options = {
            let config = runtime.config.read().unwrap();
            TcpSocketOptions::from_options(&config.options).unwrap()
        };
        let new_listener = bind_tcp("127.0.0.1:0".parse().unwrap(), false, &options, 128)
            .await
            .unwrap();
        assert_eq!(
            get_listener_socket_option(&new_listener, libc::TCP_DEFER_ACCEPT),
            0
        );

        drop((listener, new_listener));
        // A draining runtime releases the listening port with its accept task.
        let rebound = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
        drop(rebound);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    fn get_listener_socket_option(listener: &TcpListener, option: libc::c_int) -> libc::c_int {
        use std::os::fd::AsRawFd;

        let mut value = 0;
        let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
        let status = unsafe {
            libc::getsockopt(
                listener.as_raw_fd(),
                libc::IPPROTO_TCP,
                option,
                &mut value as *mut libc::c_int as *mut libc::c_void,
                &mut length,
            )
        };
        assert_eq!(status, 0, "getsockopt({option}) failed");
        value
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn accepted_tcp_streams_use_current_options_and_keep_old_socket_values() {
        use std::os::fd::AsRawFd;

        fn get_int(fd: libc::c_int, level: libc::c_int, option: libc::c_int) -> libc::c_int {
            let mut value = 0;
            let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
            let status = unsafe {
                libc::getsockopt(
                    fd,
                    level,
                    option,
                    &mut value as *mut libc::c_int as *mut libc::c_void,
                    &mut length,
                )
            };
            assert_eq!(status, 0, "getsockopt({option}) failed");
            value
        }

        let dir = test_dir("accepted-tcp-options");
        let config_path = dir.join("pgbrouncer.ini");
        fs::write(
            &config_path,
            "[pgbouncer]\nlisten_addr = 127.0.0.1\nunix_socket_dir =\n\
             tcp_keepalive = 1\ntcp_keepidle = 61\ntcp_keepintvl = 7\n\
             tcp_keepcnt = 4\ntcp_user_timeout = 1234\n\
             [databases]\napp = host=127.0.0.1 port=5432 dbname=app user=app_user\n",
        )
        .unwrap();
        let runtime = Runtime::new(TxnConfig::load(&config_path).unwrap());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let client = TcpStream::connect(address);
        let (client, old_stream) = tokio::join!(client, listener.accept());
        let client = client.unwrap();
        let (old_stream, _) = old_stream.unwrap();
        configure_accepted_tcp_stream(&old_stream, &runtime).unwrap();

        runtime
            .config
            .write()
            .unwrap()
            .options
            .insert("tcp_keepidle".to_owned(), "89".to_owned());
        let new_client = TcpStream::connect(address);
        let (new_client, new_stream) = tokio::join!(new_client, listener.accept());
        let new_client = new_client.unwrap();
        let (new_stream, _) = new_stream.unwrap();
        configure_accepted_tcp_stream(&new_stream, &runtime).unwrap();

        assert_eq!(
            get_int(
                old_stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE
            ),
            61
        );
        assert_eq!(
            get_int(
                new_stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE
            ),
            89
        );
        assert_eq!(
            get_int(
                old_stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT
            ),
            1234
        );
        assert_eq!(
            get_int(
                new_stream.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT
            ),
            1234
        );

        drop((client, old_stream, new_client, new_stream));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_owns_a_private_socket_file() {
        let dir = test_dir("owned");
        let path = dir.join(".s.PGSQL.6999");
        {
            let endpoint = UnixEndpoint::bind(&dir, 6999, 0o700, None).await.unwrap();
            let metadata = fs::metadata(&path).unwrap();
            assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
            assert_eq!(metadata.gid(), fs::metadata(&dir).unwrap().gid());

            let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
            let (server, _) = endpoint.listener.accept().await.unwrap();
            assert_eq!(server.peer_cred().unwrap().uid(), metadata.uid());
        }
        assert!(!path.exists(), "dropping the endpoint must remove its file");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn spawned_unix_listener_keeps_its_socket_file_until_stopped() {
        let dir = test_dir("spawned-listener");
        let port_probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = port_probe.local_addr().unwrap().port();
        drop(port_probe);

        let config_path = dir.join("pgbrouncer.ini");
        fs::write(
            &config_path,
            format!(
                "[pgbouncer]\nlisten_addr =\nlisten_port = {port}\n\
                 unix_socket_dir = {}\nunix_socket_mode = 0700\n\
                 pool_mode = transaction\nauth_type = trust\n\
                 [databases]\napp = host=127.0.0.1 port=5432 dbname=app user=app_user\n",
                dir.display()
            ),
        )
        .unwrap();
        let runtime = Runtime::new(TxnConfig::load(&config_path).unwrap());
        let endpoint = UnixEndpoint::bind(&dir, port, 0o700, None).await.unwrap();
        let path = dir.join(format!(".s.PGSQL.{port}"));
        let listener = spawn_unix_listener(
            endpoint,
            runtime,
            Arc::new(AtomicUsize::new(0)),
            Arc::new(AtomicBool::new(false)),
        );

        let socket_exists_while_serving = path.exists();
        listener.abort();
        let _ = listener.await;

        assert!(socket_exists_while_serving);
        assert!(
            !path.exists(),
            "stopping the listener must remove its socket"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_applies_an_explicit_socket_group() {
        let dir = test_dir("group");
        let gid = fs::metadata(&dir).unwrap().gid();
        let group = group_name_for(gid);
        let endpoint = UnixEndpoint::bind(&dir, 6993, 0o770, Some(&group))
            .await
            .unwrap();
        let metadata = fs::metadata(&endpoint.socket_path.path).unwrap();
        assert_eq!(metadata.gid(), gid);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o770);
        drop(endpoint);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn operator_directory_handoff_preserves_both_instance_sockets() {
        use std::os::unix::fs::symlink;

        let root = test_dir("handoff");
        let old_dir = root.join("instance-old");
        let new_dir = root.join("instance-new");
        fs::create_dir(&old_dir).unwrap();
        fs::create_dir(&new_dir).unwrap();
        let current_dir = root.join("current");
        symlink("instance-old", &current_dir).unwrap();

        let old = UnixEndpoint::bind(&old_dir, 6995, 0o700, None)
            .await
            .unwrap();
        let old_socket = old_dir.join(".s.PGSQL.6995");
        assert!(
            fs::symlink_metadata(&old_socket)
                .unwrap()
                .file_type()
                .is_socket()
        );
        let mut old_client = tokio::net::UnixStream::connect(current_dir.join(".s.PGSQL.6995"))
            .await
            .unwrap();
        let (mut old_server, _) = old.listener.accept().await.unwrap();

        let new = UnixEndpoint::bind(&new_dir, 6995, 0o700, None)
            .await
            .unwrap();
        let new_socket = new_dir.join(".s.PGSQL.6995");
        assert!(
            old_socket.exists(),
            "starting the new instance must keep the old socket"
        );
        assert!(
            fs::symlink_metadata(&new_socket)
                .unwrap()
                .file_type()
                .is_socket()
        );

        let next_dir = root.join("current.next");
        symlink("instance-new", &next_dir).unwrap();
        fs::rename(&next_dir, &current_dir).unwrap();

        let new_client = tokio::net::UnixStream::connect(current_dir.join(".s.PGSQL.6995"))
            .await
            .unwrap();
        let (new_server, _) = new.listener.accept().await.unwrap();
        drop((new_client, new_server));

        drop(old);
        assert!(!old_socket.exists());
        assert!(
            new_socket.exists(),
            "stopping the old instance must preserve the new socket"
        );
        assert_eq!(
            fs::canonicalize(&current_dir).unwrap(),
            fs::canonicalize(&new_dir).unwrap()
        );

        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        old_client.write_all(b"x").await.unwrap();
        let mut byte = [0; 1];
        old_server.read_exact(&mut byte).await.unwrap();
        assert_eq!(byte, *b"x");
        drop((old_client, old_server));

        drop(new);
        assert!(!new_socket.exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_does_not_remove_a_socket_from_an_existing_instance() {
        let dir = test_dir("owned-socket");
        let path = dir.join(".s.PGSQL.6994");
        let stale = std::os::unix::net::UnixListener::bind(&path).unwrap();
        drop(stale);

        let error = match UnixEndpoint::bind(&dir, 6994, 0o700, None).await {
            Err(error) => error,
            Ok(_) => panic!("a pre-existing socket path must be preserved"),
        };
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(
            path.exists(),
            "startup must not unlink a socket it does not own"
        );
        fs::remove_file(&path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_error_after_bind_removes_only_its_socket_inode() {
        let dir = test_dir("failed-bind-cleanup");
        let path = dir.join(".s.PGSQL.6992");
        let error = UnixEndpoint::bind(
            &dir,
            6992,
            0o700,
            Some("pgbrouncer-test-group-that-does-not-exist"),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(
            !path.exists(),
            "a failed group lookup must remove the socket created by this bind"
        );

        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_drop_preserves_a_replacement_socket_inode() {
        let dir = test_dir("replacement-socket");
        let path = dir.join(".s.PGSQL.6991");
        let endpoint = UnixEndpoint::bind(&dir, 6991, 0o700, None).await.unwrap();
        fs::remove_file(&path).unwrap();
        let replacement = UnixListener::bind(&path).unwrap();

        drop(endpoint);
        assert!(
            fs::symlink_metadata(&path).unwrap().file_type().is_socket(),
            "dropping the endpoint must preserve another inode at its path"
        );

        drop(replacement);
        fs::remove_file(&path).unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_refuses_a_non_socket_path() {
        let dir = test_dir("non-socket");
        let plain = dir.join(".s.PGSQL.6997");
        fs::write(&plain, b"not a socket").unwrap();
        let error = UnixEndpoint::bind(&dir, 6997, 0o700, None)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert!(plain.exists(), "a regular file must not be removed");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn unix_endpoint_keeps_a_live_socket_file() {
        let dir = test_dir("live");
        let path = dir.join(".s.PGSQL.6996");
        let listener = UnixListener::bind(&path).unwrap();

        let error = UnixEndpoint::bind(&dir, 6996, 0o700, None)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::AddrInUse);
        assert!(path.exists(), "a live socket must not be removed");

        let client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (server, _) = tokio::time::timeout(Duration::from_secs(1), listener.accept())
            .await
            .expect("the existing listener must accept a real connection")
            .unwrap();
        drop((server, client));
        drop(listener);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn empty_ini_listen_addr_binds_only_the_unix_socket() {
        let dir = test_dir("unix-only");
        let probe = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = probe.local_addr().unwrap().port();

        let config_path = dir.join("pgbrouncer.ini");
        let source = format!(
            "[pgbouncer]\nlisten_addr =\nlisten_port = {port}\nunix_socket_dir = {}\n\
             unix_socket_mode = 0700\npool_mode = transaction\nauth_type = trust\n\
             [databases]\napp = host=127.0.0.1 port=5432 dbname=app user=app_user\n",
            dir.display()
        );
        fs::write(&config_path, &source).unwrap();

        let config = TxnConfig::load(&config_path).unwrap();
        assert_eq!(config.listen_socket().unwrap(), None);
        let endpoints = bind_endpoints(&config).await.unwrap();
        assert!(endpoints.tcp.is_none());
        assert!(endpoints.unix.is_some());
        assert!(dir.join(format!(".s.PGSQL.{port}")).exists());

        drop(probe);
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
