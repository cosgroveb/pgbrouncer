//! Startup, client authentication, and PostgreSQL connection setup for transaction pooling.
//!
//! `read_login` parses the client's startup packet. `authenticate` checks the
//! client against the auth file and the admin rules. `connect` opens a
//! PostgreSQL connection, completes its startup, and keeps the welcome messages
//! that the pool replays to each client.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
#[cfg(test)]
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::Bytes;
use hmac::{Hmac, Mac};
use md5::{Digest as _, Md5};
use openssl::hash::MessageDigest;
use openssl::pkcs5;
use sha2::{Digest as _, Sha256};
use stringprep::saslprep;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::UnixStream;
#[cfg(test)]
use tokio::time::timeout;

use crate::protocol::{
    FrameReader, MAX_STARTUP_PACKET, frame, frame_body, frame_kind, parameter_status,
};
use crate::transaction::BoxStream;
use crate::txn_cancel::CancelKey;
use crate::txn_config::{
    AuthHbaMethod, BackendHost, Level, Route, TargetSessionAttrs, TxnConfig, log,
};
use crate::txn_params::Tracking;

#[cfg(test)]
use crate::txn_config::LoadBalanceHosts;

const PROTOCOL_3_0: u32 = 196_608;
const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;

const ADMIN_DATABASE: &str = "pgbouncer";
const ADMIN_USER: &str = "pgbouncer";
pub(crate) const DEFAULT_AUTH_TYPE: &str = "md5";
const SCRAM_MECHANISM: &str = "SCRAM-SHA-256";
const SCRAM_PREFIX: &str = "SCRAM-SHA-256$";
const SCRAM_ITERATIONS: u32 = 4096;
pub(crate) const MAX_SCRAM_ITERATIONS: u32 = 1_000_000;

const AUTH_OK: u32 = 0;
const AUTH_CLEARTEXT: u32 = 3;
const AUTH_MD5: u32 = 5;
const AUTH_SASL: u32 = 10;
const AUTH_SASL_CONTINUE: u32 = 11;
const AUTH_SASL_FINAL: u32 = 12;

const SQLSTATE_PROTOCOL: &str = "08P01";
const SQLSTATE_CONNECTION_FAILURE: &str = "08006";
const SQLSTATE_UNABLE_TO_CONNECT: &str = "08001";
const SQLSTATE_INVALID_PASSWORD: &str = "28P01";
const SQLSTATE_INVALID_AUTHORIZATION: &str = "28000";
const SQLSTATE_FEATURE_NOT_SUPPORTED: &str = "0A000";
const SQLSTATE_CANNOT_CONNECT_NOW: &str = "57P03";
const TARGET_SESSION_ATTRS_FAILURE: &str = "server does not satisfy target_session_attrs";
const SERVER_DNS_LOOKUP_FAILURE: &str = "server DNS lookup failed";

/// Startup settings that the client sent, after parsing.
#[derive(Debug)]
pub struct Login {
    pub user: String,
    pub database: String,
    /// Top-level startup parameters and expanded `options`, keyed in lowercase.
    pub params: HashMap<String, String>,
    /// Keys that came from the `options` parameter rather than the top level.
    option_params: HashSet<String>,
    /// SCRAM keys from this login, kept for backend pass-through.
    passthrough: OnceLock<Passthrough>,
}

impl Login {
    /// Starts a forced-user backend without inheriting any frontend session state.
    pub(crate) fn for_route(route: &Route) -> Self {
        Self {
            user: route.user.clone(),
            database: route.name.clone(),
            params: HashMap::new(),
            option_params: HashSet::new(),
            passthrough: OnceLock::new(),
        }
    }
}

/// The first packet on a PostgreSQL connection is either a login or a
/// CancelRequest that must be routed to an active frontend session.
pub enum Startup {
    Login(Box<Login>),
    Cancel(CancelKey),
}

/// The selected backend, including the concrete address used for cancellation
/// and the configured hostname used for TLS certificate verification.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum BackendEndpoint {
    Tcp {
        address: SocketAddr,
        tls_server_name: String,
    },
    Unix {
        path: PathBuf,
    },
}

/// PostgreSQL's backend key for cancel requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackendKeyData {
    pub process_id: u32,
    pub secret_key: u32,
}

/// A PostgreSQL connection after startup. `welcome` holds the frames that the
/// pool replays to clients: `R0`, the server's `S` frames, and `Z`.
pub struct BackendSocket {
    pub reader: FrameReader<ReadHalf<BoxStream>>,
    pub writer: WriteHalf<BoxStream>,
    pub welcome: Vec<Bytes>,
    pub endpoint: BackendEndpoint,
    pub backend_key: BackendKeyData,
    pub local_addr: Option<SocketAddr>,
}

struct BackendStartup {
    welcome: Vec<Bytes>,
    backend_key: BackendKeyData,
}

/// A login failure that carries the SQLSTATE and text the client should see.
#[derive(Clone, Debug)]
pub struct LoginError {
    sqlstate: String,
    message: String,
    /// PostgreSQL's ErrorResponse, forwarded unchanged when present.
    server_frame: Option<Bytes>,
    /// Close the client without sending an ErrorResponse.
    silent: bool,
}

impl fmt::Display for LoginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for LoginError {}

/// Keeps the SCRAM keys from a client login so the backend can use them.
struct Passthrough {
    user: String,
    /// The stored SCRAM secret that the keys belong to.
    secret: String,
    client_key: [u8; 32],
    server_key: [u8; 32],
}

impl fmt::Debug for Passthrough {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Passthrough")
            .field("user", &self.user)
            .field("keys", &"<redacted>")
            .finish()
    }
}

/// Builds an io error that carries a login failure.
fn login_error(sqlstate: &str, message: impl Into<String>) -> io::Error {
    io::Error::other(LoginError {
        sqlstate: sqlstate.to_owned(),
        message: message.into(),
        server_frame: None,
        silent: false,
    })
}

fn reject<T>(sqlstate: &str, message: impl Into<String>) -> io::Result<T> {
    Err(login_error(sqlstate, message))
}

fn protocol_error<T>(message: impl Into<String>) -> io::Result<T> {
    reject(SQLSTATE_PROTOCOL, message)
}

/// Builds a FATAL ErrorResponse for the client.
pub fn pooler_error(sqlstate: &str, message: &str) -> Bytes {
    let mut body = Vec::new();
    for (kind, value) in [
        (b'S', "FATAL"),
        (b'V', "FATAL"),
        (b'C', sqlstate),
        (b'M', message),
    ] {
        body.push(kind);
        body.extend(value.bytes().filter(|byte| *byte != 0));
        body.push(0);
    }
    body.push(0);
    frame(b'E', &body).expect("short pooler error fits in a frame")
}

/// Returns the ErrorResponse to send for a startup failure, or `None` when the
/// client should be closed without a response.
pub fn client_frame(error: &io::Error) -> Option<Bytes> {
    if let Some(login) = error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<LoginError>())
    {
        if login.silent {
            return None;
        }
        return Some(match &login.server_frame {
            Some(frame) => frame.clone(),
            None => pooler_error(&login.sqlstate, &login.message),
        });
    }
    match error.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::BrokenPipe => None,
        _ => Some(pooler_error(SQLSTATE_PROTOCOL, &error.to_string())),
    }
}

/// Returns whether a backend startup failed because PostgreSQL rejected its
/// password. The pool uses this to fail every waiter after one stale credential
/// attempt.
pub fn is_password_authentication_failure(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<LoginError>())
        .is_some_and(|login| {
            login.sqlstate == SQLSTATE_INVALID_PASSWORD && login.server_frame.is_some()
        })
}

/// Clones a startup error while preserving its PostgreSQL SQLSTATE and frame.
pub fn clone_login_error(error: &io::Error) -> Option<io::Error> {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<LoginError>())
        .cloned()
        .map(io::Error::other)
}

/// Returns whether a backend login failed the route's target-session policy.
pub fn is_target_session_attrs_failure(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<LoginError>())
        .is_some_and(|login| login.message == TARGET_SESSION_ATTRS_FAILURE)
}

/// Returns whether PostgreSQL sent an ErrorResponse during backend startup.
pub fn has_backend_error_response(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<LoginError>())
        .is_some_and(|login| login.server_frame.is_some())
}

/// Returns whether a server startup error can be retried on another host.
pub fn is_retryable_backend_login_failure(error: &io::Error) -> bool {
    error
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<LoginError>())
        .is_none_or(|login| {
            login.sqlstate != SQLSTATE_INVALID_PASSWORD
                && (login.server_frame.is_none() || login.sqlstate == SQLSTATE_CANNOT_CONNECT_NOW)
        })
}

fn dns_lookup_failure(error: io::Error) -> io::Error {
    io::Error::new(
        error.kind(),
        format!("{SERVER_DNS_LOOKUP_FAILURE}: {error}"),
    )
}

/// Reads the client's startup packet. Answers SSL and GSS encryption requests
/// with `N`, because this pooler does not terminate TLS or GSSAPI.
pub async fn read_startup(stream: &mut BoxStream) -> io::Result<Startup> {
    let mut encryption_requested = false;
    loop {
        let packet = read_startup_packet(stream).await?;
        let code = u32::from_be_bytes([packet[0], packet[1], packet[2], packet[3]]);
        match code {
            SSL_REQUEST | GSSENC_REQUEST => {
                if packet.len() != 4 || encryption_requested {
                    return protocol_error("unexpected PostgreSQL encryption request");
                }
                encryption_requested = true;
                stream.write_all(b"N").await?;
                stream.flush().await?;
                continue;
            }
            CANCEL_REQUEST => {
                if packet.len() != 12 {
                    return protocol_error("invalid PostgreSQL cancel request length");
                }
                let process_id = u32::from_be_bytes(packet[4..8].try_into().unwrap());
                let secret_key = u32::from_be_bytes(packet[8..12].try_into().unwrap());
                return Ok(Startup::Cancel(CancelKey {
                    process_id,
                    secret_key,
                }));
            }
            _ => {}
        }

        let major = code >> 16;
        let minor = code & 0xffff;
        if major != 3 {
            return protocol_error(format!(
                "unsupported frontend protocol {major}.{minor}: server supports 3.0 to 3.0"
            ));
        }
        let fields = parse_startup_fields(&packet[4..])?;
        if fields.replication {
            return reject(
                SQLSTATE_FEATURE_NOT_SUPPORTED,
                "replication connections are not supported by transaction pooling",
            );
        }
        if minor != 0 || !fields.protocol_extensions.is_empty() {
            negotiate_protocol(stream, &fields.protocol_extensions).await?;
        }
        let Some(user) = fields.user.filter(|user| !user.is_empty()) else {
            return protocol_error("no username supplied");
        };
        let database = fields
            .database
            .filter(|database| !database.is_empty())
            .unwrap_or_else(|| user.clone());
        return Ok(Startup::Login(Box::new(Login {
            user,
            database,
            params: fields.params,
            option_params: fields.option_params,
            passthrough: OnceLock::new(),
        })));
    }
}

/// Reads a normal frontend login. This helper remains useful in startup tests
/// and rejects cancellation packets that do not go through the runtime router.
#[cfg(test)]
pub async fn read_login(stream: &mut BoxStream) -> io::Result<Login> {
    match read_startup(stream).await? {
        Startup::Login(login) => Ok(*login),
        Startup::Cancel(_) => Err(io::Error::other(LoginError {
            sqlstate: SQLSTATE_PROTOCOL.to_owned(),
            message: "cancel requests are not supported on this port".to_owned(),
            server_frame: None,
            silent: true,
        })),
    }
}

/// Startup settings after the connection has been parsed.
#[derive(Default)]
struct StartupFields {
    user: Option<String>,
    database: Option<String>,
    replication: bool,
    params: HashMap<String, String>,
    option_params: HashSet<String>,
    protocol_extensions: Vec<String>,
}

async fn read_startup_packet(stream: &mut BoxStream) -> io::Result<Vec<u8>> {
    let mut length_bytes = [0; 4];
    stream.read_exact(&mut length_bytes).await?;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if !(8..=MAX_STARTUP_PACKET).contains(&length) {
        return protocol_error(format!("invalid PostgreSQL startup packet length {length}"));
    }
    let mut packet = vec![0; length - 4];
    stream.read_exact(&mut packet).await?;
    Ok(packet)
}

/// Sends NegotiateProtocolVersion for a 3.x request that this pooler cannot fully serve.
async fn negotiate_protocol<W: AsyncWrite + Unpin>(
    stream: &mut W,
    extensions: &[String],
) -> io::Result<()> {
    let mut body = 0u32.to_be_bytes().to_vec();
    body.extend_from_slice(&(extensions.len() as u32).to_be_bytes());
    for name in extensions {
        body.extend_from_slice(name.as_bytes());
        body.push(0);
    }
    send(stream, b'v', &body).await
}

fn parse_startup_fields(bytes: &[u8]) -> io::Result<StartupFields> {
    let mut fields = StartupFields::default();
    let mut position = 0;
    loop {
        let Some(key) = next_cstring(bytes, &mut position) else {
            return protocol_error("startup parameters lack a terminator");
        };
        if key.is_empty() {
            break;
        }
        let Some(value) = next_cstring(bytes, &mut position) else {
            return protocol_error("startup parameter has no value");
        };
        let key = utf8(key, "startup parameter name")?;
        let value = utf8(value, "startup parameter value")?;
        if key.starts_with("_pq_.") {
            fields.protocol_extensions.push(key.to_owned());
            continue;
        }
        match key {
            "user" => fields.user = Some(value.to_owned()),
            "database" => fields.database = Some(value.to_owned()),
            "replication" => {
                if let Some(replication) = replication_value(value) {
                    fields.replication = replication;
                }
            }
            "options" => {
                for (name, option_value) in parse_options(value)? {
                    let name = name.to_ascii_lowercase();
                    fields.option_params.insert(name.clone());
                    fields.params.insert(name, option_value);
                }
            }
            _ => {
                let name = key.to_ascii_lowercase();
                fields.option_params.remove(&name);
                fields.params.insert(name, value.to_owned());
            }
        }
    }
    if position != bytes.len() {
        return protocol_error("invalid startup packet layout: expected terminator as last byte");
    }
    Ok(fields)
}

/// Parses PostgreSQL replication booleans and the logical replication value.
fn replication_value(value: &str) -> Option<bool> {
    if value == "database" {
        return Some(true);
    }

    if value == "1" {
        return Some(true);
    }
    if value == "0" {
        return Some(false);
    }

    let value = value.to_ascii_lowercase();
    let mut result = None;
    for (word, enabled) in [
        ("true", true),
        ("yes", true),
        ("on", true),
        ("false", false),
        ("no", false),
        ("off", false),
    ] {
        if !value.is_empty() && word.starts_with(&value) {
            if result.is_some() {
                return None;
            }
            result = Some(enabled);
        }
    }
    result
}

/// Parses `-c name=value` and `--name=value` tokens from the `options` parameter.
/// The grammar follows client.c `set_startup_options`.
fn parse_options(options: &str) -> io::Result<Vec<(String, String)>> {
    let bytes = options.as_bytes();
    let mut position = 0;
    let mut parsed = Vec::new();
    loop {
        position = skip_c_space(bytes, position);
        if position >= bytes.len() {
            return Ok(parsed);
        }
        if bytes[position..].starts_with(b"-c") {
            position = skip_c_space(bytes, position + 2);
        } else if bytes[position..].starts_with(b"--") {
            position += 2;
        } else {
            return options_error();
        }
        let token = read_escaped_token(bytes, &mut position);
        let token = String::from_utf8(token)
            .map_err(|_| login_error(SQLSTATE_PROTOCOL, "invalid options encoding"))?;
        let Some((name, value)) = token.split_once('=') else {
            return options_error();
        };
        parsed.push((name.to_owned(), value.to_owned()));
    }
}

fn options_error<T>() -> io::Result<T> {
    protocol_error(
        "unsupported options startup parameter: only '-c config=val' and '--config=val' are allowed",
    )
}

fn is_c_space(byte: u8) -> bool {
    matches!(byte, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn skip_c_space(bytes: &[u8], mut position: usize) -> usize {
    while bytes.get(position).is_some_and(|byte| is_c_space(*byte)) {
        position += 1;
    }
    position
}

/// Reads a token where a backslash escapes the next byte. The token ends at
/// unescaped whitespace (client.c `read_escaped_token`).
fn read_escaped_token(bytes: &[u8], position: &mut usize) -> Vec<u8> {
    let mut token = Vec::new();
    while let Some(&byte) = bytes.get(*position) {
        if byte == b'\\' {
            *position += 1;
            match bytes.get(*position) {
                Some(&escaped) => {
                    token.push(escaped);
                    *position += 1;
                }
                None => break,
            }
        } else if is_c_space(byte) {
            break;
        } else {
            token.push(byte);
            *position += 1;
        }
    }
    token
}

fn next_cstring<'a>(bytes: &'a [u8], position: &mut usize) -> Option<&'a [u8]> {
    let rest = &bytes[*position..];
    let end = rest.iter().position(|byte| *byte == 0)?;
    *position += end + 1;
    Some(&rest[..end])
}

fn utf8<'a>(bytes: &'a [u8], what: &str) -> io::Result<&'a str> {
    match std::str::from_utf8(bytes) {
        Ok(text) => Ok(text),
        Err(_) => protocol_error(format!("invalid {what} encoding")),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Classification {
    Tracked,
    Ignored,
    Unsupported,
}

/// Mirrors client.c `decide_startup_pool` and `set_startup_options`.
/// Top-level `application_name` is always accepted. Other names check the
/// ignore list first, then tracking. An option that is neither tracked nor
/// ignored is accepted only when `options` itself is ignored.
fn classify(tracking: &Tracking, name: &str, from_options: bool) -> Classification {
    if !from_options && name == "application_name" {
        return Classification::Tracked;
    }
    if tracking.is_ignored(name) {
        return Classification::Ignored;
    }
    if tracking.is_tracked(name) {
        return Classification::Tracked;
    }
    if from_options && tracking.is_ignored("options") {
        return Classification::Ignored;
    }
    Classification::Unsupported
}

/// Loads the tracked/ignored policy, or reports a bad config value to the client.
fn startup_tracking(config: &TxnConfig) -> io::Result<Tracking> {
    Tracking::from_options(&config.options)
        .map_err(|error| login_error(SQLSTATE_PROTOCOL, format!("bouncer config error: {error}")))
}

fn validate_parameters(login: &Login, tracking: &Tracking) -> io::Result<()> {
    let mut names: Vec<&String> = login.params.keys().collect();
    names.sort();
    for name in names {
        let from_options = login.option_params.contains(name);
        if classify(tracking, name, from_options) == Classification::Unsupported {
            return if from_options {
                reject(
                    SQLSTATE_PROTOCOL,
                    format!("unsupported startup parameter in options: {name}"),
                )
            } else {
                reject(
                    SQLSTATE_PROTOCOL,
                    format!("unsupported startup parameter: {name}"),
                )
            };
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AuthType {
    Hba,
    Trust,
    Plain,
    Md5,
    Scram,
}

fn auth_type(config: &TxnConfig) -> io::Result<AuthType> {
    let value = config
        .options
        .get("auth_type")
        .map(String::as_str)
        .unwrap_or(DEFAULT_AUTH_TYPE);
    match value {
        "hba" => Ok(AuthType::Hba),
        "trust" => Ok(AuthType::Trust),
        "plain" => Ok(AuthType::Plain),
        "md5" => Ok(AuthType::Md5),
        "scram-sha-256" => Ok(AuthType::Scram),
        other => reject(
            SQLSTATE_FEATURE_NOT_SUPPORTED,
            format!("auth_type {other} is not supported by transaction pooling"),
        ),
    }
}

/// Authenticates the client. On success it returns without sending
/// `AuthenticationOk`, because the backend welcome supplies that message.
pub async fn authenticate(
    stream: &mut BoxStream,
    login: &Login,
    config: &TxnConfig,
    local_peer: Option<u32>,
    remote_ip: Option<IpAddr>,
) -> io::Result<()> {
    let tracking = startup_tracking(config)?;
    validate_parameters(login, &tracking)?;

    if login.database == ADMIN_DATABASE {
        if local_peer == Some(process_uid()) && login.user == ADMIN_USER {
            return Ok(());
        }
        if !config.user_list_contains("admin_users", &login.user)
            && !config.user_list_contains("stats_users", &login.user)
        {
            return reject(SQLSTATE_INVALID_AUTHORIZATION, "not allowed");
        }
    }

    let stored = config.passwords.get(&login.user).map(String::as_str);
    if stored.is_none() && auth_query_configured(config, &login.database) {
        return reject(
            SQLSTATE_FEATURE_NOT_SUPPORTED,
            "auth_query is not supported by transaction pooling",
        );
    }
    match auth_type(config)? {
        AuthType::Hba => {
            let Some(method) = config.auth_hba_method(&login.database, &login.user, remote_ip)
            else {
                return reject(SQLSTATE_PROTOCOL, "no authentication method is found");
            };
            match method {
                AuthHbaMethod::Reject => reject(SQLSTATE_PROTOCOL, "login rejected"),
                AuthHbaMethod::Trust => match stored {
                    Some(_) => Ok(()),
                    None => reject(
                        SQLSTATE_INVALID_AUTHORIZATION,
                        "\"trust\" authentication failed",
                    ),
                },
                AuthHbaMethod::Md5 if stored.is_some_and(is_scram_secret) => {
                    scram_auth(stream, login, stored, scram_iterations(config)).await
                }
                AuthHbaMethod::Md5 => md5_auth(stream, login, stored).await,
                AuthHbaMethod::Scram => {
                    scram_auth(stream, login, stored, scram_iterations(config)).await
                }
            }
        }
        AuthType::Trust => match stored {
            Some(_) => Ok(()),
            None => reject(
                SQLSTATE_INVALID_AUTHORIZATION,
                "\"trust\" authentication failed",
            ),
        },
        AuthType::Plain => plain_auth(stream, login, stored).await,
        AuthType::Md5 if stored.is_some_and(is_scram_secret) => {
            scram_auth(stream, login, stored, scram_iterations(config)).await
        }
        AuthType::Md5 => md5_auth(stream, login, stored).await,
        AuthType::Scram => scram_auth(stream, login, stored, scram_iterations(config)).await,
    }
}

fn scram_iterations(config: &TxnConfig) -> u32 {
    config
        .options
        .get("scram_iterations")
        .and_then(|value| value.parse::<u32>().ok())
        .filter(|count| (1..=MAX_SCRAM_ITERATIONS).contains(count))
        .unwrap_or(SCRAM_ITERATIONS)
}

/// Returns whether this database requests an auth query that this runtime does
/// not implement. A database setting overrides the global setting, including
/// when the database setting is empty.
fn auth_query_configured(config: &TxnConfig, database: &str) -> bool {
    let query = config
        .databases
        .get(database)
        .and_then(|settings| settings.get("auth_query"))
        .or_else(|| config.options.get("auth_query"));
    query.is_some_and(|query| !query.trim().is_empty() && query != "<empty>")
}

async fn plain_auth(stream: &mut BoxStream, login: &Login, stored: Option<&str>) -> io::Result<()> {
    send(stream, b'R', &AUTH_CLEARTEXT.to_be_bytes()).await?;
    let password = read_password(stream).await?;
    let accepted = match stored {
        Some(stored) if is_scram_secret(stored) => match ScramSecret::parse(stored) {
            Some(secret) => verify_scram_password(password.clone(), secret).await?,
            None => false,
        },
        Some(stored) if is_md5_hash(stored) => ct_eq(
            md5_password(&login.user, &password).as_bytes(),
            stored.as_bytes(),
        ),
        Some(stored) => !stored.is_empty() && ct_eq(password.as_bytes(), stored.as_bytes()),
        None => false,
    };
    password_result(accepted)
}

async fn md5_auth(stream: &mut BoxStream, login: &Login, stored: Option<&str>) -> io::Result<()> {
    let salt: [u8; 4] = random_bytes()?;
    let mut body = AUTH_MD5.to_be_bytes().to_vec();
    body.extend_from_slice(&salt);
    send(stream, b'R', &body).await?;

    let response = read_password(stream).await?;
    let accepted = stored
        .and_then(|stored| md5_inner(&login.user, stored))
        .is_some_and(|inner| ct_eq(md5_response(&inner, &salt).as_bytes(), response.as_bytes()));
    password_result(accepted)
}

fn password_result(accepted: bool) -> io::Result<()> {
    if accepted {
        Ok(())
    } else {
        reject(SQLSTATE_INVALID_PASSWORD, "password authentication failed")
    }
}

/// Runs the SCRAM-SHA-256 server side. A stored plaintext password derives an
/// ad-hoc secret. A stored SCRAM secret keeps its keys for pass-through. A
/// missing or unusable entry gets a random secret, so the exchange still
/// fails the same way for an unknown user.
async fn scram_auth(
    stream: &mut BoxStream,
    login: &Login,
    stored: Option<&str>,
    iterations: u32,
) -> io::Result<()> {
    let (secret, pass_through_secret) = match stored {
        Some(text) if is_scram_secret(text) => match ScramSecret::parse(text) {
            Some(secret) => (secret, Some(text)),
            None => (ScramSecret::random(iterations)?, None),
        },
        Some(text) if !text.is_empty() && !is_md5_hash(text) => (
            derive_scram_secret(text.to_owned(), random_bytes::<16>()?.to_vec(), iterations)
                .await?,
            None,
        ),
        _ => (ScramSecret::random(iterations)?, None),
    };

    let mut mechanisms = SCRAM_MECHANISM.as_bytes().to_vec();
    mechanisms.extend_from_slice(&[0, 0]);
    send(stream, b'R', &sasl_body(AUTH_SASL, &mechanisms)).await?;

    let (mechanism, initial) = read_sasl_initial(stream).await?;
    if mechanism != SCRAM_MECHANISM {
        return protocol_error("client selected an invalid SASL authentication mechanism");
    }
    let client_first = parse_client_first(&initial)?;

    let nonce = format!("{}{}", client_first.nonce, random_nonce()?);
    let server_first = format!(
        "r={nonce},s={},i={}",
        BASE64.encode(&secret.salt),
        secret.iterations
    );
    send(
        stream,
        b'R',
        &sasl_body(AUTH_SASL_CONTINUE, server_first.as_bytes()),
    )
    .await?;

    let response = read_sasl_response(stream).await?;
    let response = utf8(&response, "SCRAM client-final-message")?;
    let Some((without_proof, proof_text)) = response.rsplit_once(",p=") else {
        return protocol_error("malformed SCRAM client-final-message");
    };
    let expected_prefix = format!(
        "c={},r={nonce}",
        BASE64.encode(client_first.channel.as_bytes())
    );
    if without_proof != expected_prefix {
        return reject(SQLSTATE_INVALID_PASSWORD, "SASL authentication failed");
    }
    let proof = decode_key(proof_text)?;

    let auth_message = format!("{},{server_first},{without_proof}", client_first.bare);
    let Some((client_key, server_signature)) =
        scram_server_check(&secret, auth_message.as_bytes(), &proof)
    else {
        return reject(SQLSTATE_INVALID_PASSWORD, "SASL authentication failed");
    };

    let final_message = format!("v={}", BASE64.encode(server_signature));
    send(
        stream,
        b'R',
        &sasl_body(AUTH_SASL_FINAL, final_message.as_bytes()),
    )
    .await?;

    if let Some(secret_text) = pass_through_secret {
        let _ = login.passthrough.set(Passthrough {
            user: login.user.clone(),
            secret: secret_text.to_owned(),
            client_key,
            server_key: secret.server_key,
        });
    }
    Ok(())
}

/// Checks a SCRAM client proof. Returns the recovered client key and the
/// server signature when the proof is valid.
fn scram_server_check(
    secret: &ScramSecret,
    auth_message: &[u8],
    proof: &[u8; 32],
) -> Option<([u8; 32], [u8; 32])> {
    let client_signature = hmac_sha256(&secret.stored_key, auth_message);
    let client_key = xor(proof, &client_signature);
    if !ct_eq(&sha256(&client_key), &secret.stored_key) {
        return None;
    }
    Some((client_key, hmac_sha256(&secret.server_key, auth_message)))
}

/// Builds the SCRAM client-final-message and the expected server signature.
fn scram_client_final(
    client_key: &[u8; 32],
    server_key: &[u8; 32],
    client_first_bare: &str,
    server_first: &str,
    without_proof: &str,
) -> (String, [u8; 32]) {
    let auth_message = format!("{client_first_bare},{server_first},{without_proof}");
    let stored_key = sha256(client_key);
    let client_signature = hmac_sha256(&stored_key, auth_message.as_bytes());
    let proof = xor(client_key, &client_signature);
    let final_message = format!("{without_proof},p={}", BASE64.encode(proof));
    (
        final_message,
        hmac_sha256(server_key, auth_message.as_bytes()),
    )
}

struct ClientFirst {
    channel: String,
    bare: String,
    nonce: String,
}

fn parse_client_first(message: &[u8]) -> io::Result<ClientFirst> {
    let message = utf8(message, "SCRAM client-first-message")?;
    let channel = match message.get(..3) {
        Some(header) if header == "n,," || header == "y,," => header,
        _ => return protocol_error("unsupported SCRAM channel binding"),
    };
    let bare = &message[3..];
    let mut fields = bare.split(',');
    let username = fields.next().unwrap_or("");
    let nonce = fields
        .next()
        .and_then(|field| field.strip_prefix("r="))
        .filter(|nonce| !nonce.is_empty());
    let (true, Some(nonce)) = (username.starts_with("n="), nonce) else {
        return protocol_error("malformed SCRAM client-first-message");
    };
    Ok(ClientFirst {
        channel: channel.to_owned(),
        bare: bare.to_owned(),
        nonce: nonce.to_owned(),
    })
}

async fn read_password(stream: &mut BoxStream) -> io::Result<String> {
    let (kind, body) = read_message(stream).await?;
    if kind != b'p' {
        return protocol_error("expected PasswordMessage from client");
    }
    let Some((&0, text)) = body.split_last() else {
        return protocol_error("malformed PasswordMessage");
    };
    let password = utf8(text, "password")?;
    if password.is_empty() {
        return reject(SQLSTATE_PROTOCOL, "empty password returned by client");
    }
    Ok(password.to_owned())
}

async fn read_sasl_initial(stream: &mut BoxStream) -> io::Result<(String, Vec<u8>)> {
    let (kind, body) = read_message(stream).await?;
    if kind != b'p' {
        return protocol_error("expected SASLInitialResponse from client");
    }
    let mut position = 0;
    let Some(mechanism) = next_cstring(&body, &mut position) else {
        return protocol_error("malformed SASLInitialResponse");
    };
    let mechanism = utf8(mechanism, "SASL mechanism")?.to_owned();
    let Some(length) = body.get(position..position + 4) else {
        return protocol_error("malformed SASLInitialResponse");
    };
    let length = i32::from_be_bytes([length[0], length[1], length[2], length[3]]);
    let data = &body[position + 4..];
    if length < 0 || data.len() != length as usize {
        return protocol_error("malformed SASLInitialResponse");
    }
    Ok((mechanism, data.to_vec()))
}

async fn read_sasl_response(stream: &mut BoxStream) -> io::Result<Vec<u8>> {
    let (kind, body) = read_message(stream).await?;
    if kind != b'p' {
        return protocol_error("expected SASLResponse from client");
    }
    Ok(body)
}

/// Reads one client message with exact reads, so nothing past this message is consumed.
async fn read_message<R: AsyncRead + Unpin>(reader: &mut R) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0; 5];
    reader.read_exact(&mut header).await?;
    let length = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
    if !(4..=MAX_STARTUP_PACKET).contains(&length) {
        return protocol_error(format!("invalid client message length {length}"));
    }
    let mut body = vec![0; length - 4];
    reader.read_exact(&mut body).await?;
    Ok((header[0], body))
}

async fn send<W: AsyncWrite + Unpin>(writer: &mut W, kind: u8, body: &[u8]) -> io::Result<()> {
    writer.write_all(&frame(kind, body)?).await?;
    writer.flush().await
}

fn sasl_body(code: u32, data: &[u8]) -> Vec<u8> {
    let mut body = code.to_be_bytes().to_vec();
    body.extend_from_slice(data);
    body
}

/// Stored form of a password, from the auth file or the route.
fn is_scram_secret(text: &str) -> bool {
    text.starts_with(SCRAM_PREFIX)
}

fn is_md5_hash(text: &str) -> bool {
    text.len() == 35
        && text.starts_with("md5")
        && text[3..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The inner MD5 hash (`md5(password || user)` in hex) for a stored password.
fn md5_inner(user: &str, stored: &str) -> Option<String> {
    if is_md5_hash(stored) {
        return Some(stored[3..].to_owned());
    }
    if stored.is_empty() || is_scram_secret(stored) {
        return None;
    }
    Some(md5_hex(&[stored.as_bytes(), user.as_bytes()]))
}

fn md5_password(user: &str, password: &str) -> String {
    format!("md5{}", md5_hex(&[password.as_bytes(), user.as_bytes()]))
}

fn md5_response(inner: &str, salt: &[u8]) -> String {
    format!("md5{}", md5_hex(&[inner.as_bytes(), salt]))
}

fn md5_hex(parts: &[&[u8]]) -> String {
    let mut hasher = Md5::new();
    for part in parts {
        hasher.update(part);
    }
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

fn xor(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut output = [0; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = left[index] ^ right[index];
    }
    output
}

/// Compares secrets without returning early on the first differing byte.
fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len()
        && left
            .iter()
            .zip(right)
            .fold(0u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

/// Decodes a base64 SCRAM key or signature of exactly 32 bytes.
fn decode_key(text: &str) -> io::Result<[u8; 32]> {
    match BASE64
        .decode(text)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
    {
        Some(key) => Ok(key),
        None => protocol_error("malformed SCRAM key"),
    }
}

fn salted_password(password: &[u8], salt: &[u8], iterations: u32) -> io::Result<[u8; 32]> {
    let mut salted = [0; 32];
    pkcs5::pbkdf2_hmac(
        password,
        salt,
        iterations as usize,
        MessageDigest::sha256(),
        &mut salted,
    )
    .map_err(io::Error::other)?;
    Ok(salted)
}

async fn salted_password_async(
    password: String,
    salt: Vec<u8>,
    iterations: u32,
) -> io::Result<[u8; 32]> {
    tokio::task::spawn_blocking(move || {
        let password = scram_password(&password);
        salted_password(password.as_bytes(), &salt, iterations)
    })
    .await
    .map_err(io::Error::other)?
}

fn scram_keys(salted: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (
        hmac_sha256(salted, b"Client Key"),
        hmac_sha256(salted, b"Server Key"),
    )
}

async fn verify_scram_password(password: String, secret: ScramSecret) -> io::Result<bool> {
    tokio::task::spawn_blocking(move || {
        let password = scram_password(&password);
        let salted = salted_password(password.as_bytes(), &secret.salt, secret.iterations)?;
        let (client_key, _) = scram_keys(&salted);
        Ok(ct_eq(&sha256(&client_key), &secret.stored_key))
    })
    .await
    .map_err(io::Error::other)?
}

/// A parsed SCRAM-SHA-256 secret.
struct ScramSecret {
    iterations: u32,
    salt: Vec<u8>,
    stored_key: [u8; 32],
    server_key: [u8; 32],
}

impl ScramSecret {
    /// Derives a secret from a plaintext password.
    fn derive(password: &str, salt: Vec<u8>, iterations: u32) -> io::Result<Self> {
        let password = scram_password(password);
        let salted = salted_password(password.as_bytes(), &salt, iterations)?;
        let (client_key, server_key) = scram_keys(&salted);
        Ok(Self {
            iterations,
            salt,
            stored_key: sha256(&client_key),
            server_key,
        })
    }

    /// Parses `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>`.
    fn parse(text: &str) -> Option<Self> {
        let rest = text.strip_prefix(SCRAM_PREFIX)?;
        let (iterations_and_salt, keys) = rest.split_once('$')?;
        let (iterations, salt) = iterations_and_salt.split_once(':')?;
        let (stored_key, server_key) = keys.split_once(':')?;
        let iterations = iterations
            .parse::<u32>()
            .ok()
            .filter(|count| (1..=MAX_SCRAM_ITERATIONS).contains(count))?;
        Some(Self {
            iterations,
            salt: BASE64.decode(salt).ok()?,
            stored_key: decode_key(stored_key).ok()?,
            server_key: decode_key(server_key).ok()?,
        })
    }

    /// A random secret for an unknown user. Its exchange always fails.
    fn random(iterations: u32) -> io::Result<Self> {
        Ok(Self {
            iterations,
            salt: random_bytes::<16>()?.to_vec(),
            stored_key: random_bytes()?,
            server_key: random_bytes()?,
        })
    }
}

async fn derive_scram_secret(
    password: String,
    salt: Vec<u8>,
    iterations: u32,
) -> io::Result<ScramSecret> {
    tokio::task::spawn_blocking(move || ScramSecret::derive(&password, salt, iterations))
        .await
        .map_err(io::Error::other)?
}

fn scram_password(password: &str) -> Cow<'_, str> {
    saslprep(password).unwrap_or(Cow::Borrowed(password))
}

fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    use std::io::Read as _;

    let mut bytes = [0; N];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn random_nonce() -> io::Result<String> {
    Ok(BASE64.encode(random_bytes::<18>()?))
}

unsafe extern "C" {
    safe fn getuid() -> u32;
}

fn process_uid() -> u32 {
    getuid()
}

/// Where the backend login gets its SCRAM proof material.
enum ScramSource {
    Password(String),
    Keys {
        client_key: [u8; 32],
        server_key: [u8; 32],
    },
}

/// Client-side SCRAM state for one backend startup.
struct ScramClient {
    source: ScramSource,
    bare: String,
    nonce: String,
    expected: Option<[u8; 32]>,
    server_final_verified: bool,
}

fn verify_scram_server_final(state: &mut ScramClient, message: &str) -> io::Result<()> {
    let Some(expected) = state.expected else {
        return protocol_error("AuthenticationSASLFinal without SCRAM server response");
    };
    let signature = message
        .strip_prefix("v=")
        .and_then(|text| BASE64.decode(text).ok());
    if !signature.is_some_and(|signature| ct_eq(&signature, &expected)) {
        return reject(
            SQLSTATE_INVALID_PASSWORD,
            "server login failed: invalid server signature",
        );
    }
    state.server_final_verified = true;
    Ok(())
}

fn require_scram_server_final(state: Option<&ScramClient>) -> io::Result<()> {
    if state.is_some_and(|state| !state.server_final_verified) {
        return protocol_error(
            "AuthenticationOk arrived before the SCRAM server signature was verified",
        );
    }
    Ok(())
}

/// Opens a PostgreSQL connection and completes its startup.
#[cfg(test)]
pub async fn connect(route: &Route, login: &Login, host_index: usize) -> io::Result<BackendSocket> {
    connect_with_resolution(route, login, host_index, None, &mut false).await
}

/// Opens the selected backend using a DNS result supplied by the shared cache.
pub async fn connect_with_addresses(
    route: &Route,
    login: &Login,
    host_index: usize,
    addresses: io::Result<Vec<SocketAddr>>,
    connected: &mut bool,
) -> io::Result<BackendSocket> {
    connect_with_resolution(route, login, host_index, Some(addresses), connected).await
}

async fn connect_with_resolution(
    route: &Route,
    login: &Login,
    host_index: usize,
    addresses: Option<io::Result<Vec<SocketAddr>>>,
    connected: &mut bool,
) -> io::Result<BackendSocket> {
    let Some(host) = route.hosts.get(host_index) else {
        return reject(
            SQLSTATE_UNABLE_TO_CONNECT,
            format!("backend host index {host_index} is out of range"),
        );
    };
    let (stream, endpoint, local_addr) = open_backend(host, route, addresses, connected)
        .await
        .map_err(|error| {
            login_error(
                SQLSTATE_UNABLE_TO_CONNECT,
                format!("connect failed: {error}"),
            )
        })?;

    let (read_half, mut writer) = tokio::io::split(stream);
    let mut reader = FrameReader::new(read_half);
    let startup = backend_startup(&mut reader, &mut writer, route, login)
        .await
        .map_err(backend_failure)?;
    if !target_session_attrs_matches(route.target_session_attrs, &startup.welcome) {
        return reject(SQLSTATE_UNABLE_TO_CONNECT, TARGET_SESSION_ATTRS_FAILURE);
    }
    Ok(BackendSocket {
        reader,
        writer,
        welcome: startup.welcome,
        endpoint,
        backend_key: startup.backend_key,
        local_addr,
    })
}

async fn open_backend(
    host: &BackendHost,
    route: &Route,
    resolved_addresses: Option<io::Result<Vec<SocketAddr>>>,
    connected: &mut bool,
) -> io::Result<(BoxStream, BackendEndpoint, Option<SocketAddr>)> {
    if host.host.starts_with('/') {
        let path = PathBuf::from(format!("{}/.s.PGSQL.{}", host.host, host.port));
        let stream: BoxStream = Box::new(UnixStream::connect(&path).await?);
        *connected = true;
        return Ok((stream, BackendEndpoint::Unix { path }, None));
    }

    let addresses = match resolved_addresses {
        Some(Ok(addresses)) => addresses,
        Some(Err(error)) => return Err(dns_lookup_failure(error)),
        None => tokio::net::lookup_host((host.host.as_str(), host.port))
            .await
            .map_err(dns_lookup_failure)?
            .collect(),
    };
    let mut last_error = None;
    for address in addresses {
        match crate::txn_tls::connect_tcp(address, &host.host, route, connected).await {
            Ok((stream, peer_address, local_addr)) => {
                return Ok((
                    stream,
                    BackendEndpoint::Tcp {
                        address: peer_address,
                        tls_server_name: host.host.clone(),
                    },
                    Some(local_addr),
                ));
            }
            Err(error) => last_error = Some(error),
        }
    }
    Err(last_error.unwrap_or_else(|| {
        dns_lookup_failure(io::Error::new(
            io::ErrorKind::NotFound,
            format!("backend host {} resolved to no addresses", host.host),
        ))
    }))
}

fn target_session_attrs_matches(attrs: TargetSessionAttrs, welcome: &[Bytes]) -> bool {
    fn status<'a>(welcome: &'a [Bytes], name: &[u8]) -> Option<&'a [u8]> {
        welcome.iter().rev().find_map(|message| {
            let (parameter, value) = parameter_status(message)?;
            parameter.eq_ignore_ascii_case(name).then_some(value)
        })
    }

    fn boolean_status(welcome: &[Bytes], name: &[u8]) -> Option<bool> {
        match status(welcome, name)? {
            b"on" => Some(true),
            b"off" => Some(false),
            _ => None,
        }
    }

    let hot_standby = boolean_status(welcome, b"in_hot_standby");
    let read_only = boolean_status(welcome, b"default_transaction_read_only");
    match attrs {
        TargetSessionAttrs::Any => true,
        TargetSessionAttrs::ReadWrite => hot_standby == Some(false) && read_only == Some(false),
        TargetSessionAttrs::ReadOnly => hot_standby == Some(true) || read_only == Some(true),
        TargetSessionAttrs::Primary => hot_standby == Some(false),
        TargetSessionAttrs::Standby => hot_standby == Some(true),
    }
}

/// Wraps an unexpected failure as a connection error the client can see.
fn backend_failure(error: io::Error) -> io::Error {
    if error
        .get_ref()
        .is_some_and(|inner| inner.is::<LoginError>())
    {
        error
    } else {
        login_error(
            SQLSTATE_CONNECTION_FAILURE,
            format!("PostgreSQL startup failed: {error}"),
        )
    }
}

async fn backend_startup<R, W>(
    reader: &mut FrameReader<R>,
    writer: &mut W,
    route: &Route,
    login: &Login,
) -> io::Result<BackendStartup>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    writer.write_all(&startup_packet(route)?).await?;
    writer.flush().await?;

    let mut welcome = Vec::new();
    let mut authenticated = false;
    let mut backend_key = None;
    let mut scram: Option<ScramClient> = None;
    loop {
        let Some(message) = reader.read_frame().await? else {
            return reject(
                SQLSTATE_CONNECTION_FAILURE,
                "PostgreSQL closed the connection during startup",
            );
        };
        match frame_kind(&message) {
            b'R' => {
                let body = frame_body(&message).to_vec();
                let code = read_u32(&body)?;
                let payload = &body[4..];
                match code {
                    AUTH_OK => {
                        if authenticated {
                            return protocol_error("duplicate AuthenticationOk from PostgreSQL");
                        }
                        require_scram_server_final(scram.as_ref())?;
                        authenticated = true;
                        welcome.push(message);
                    }
                    AUTH_CLEARTEXT => {
                        let password = cleartext_password(route)?;
                        send(writer, b'p', &password).await?;
                    }
                    AUTH_MD5 => {
                        let Some(salt) = payload.get(..4) else {
                            return protocol_error("malformed MD5 authentication request");
                        };
                        let response = backend_md5_response(route, salt)?;
                        send(writer, b'p', &nul_terminated(&response)).await?;
                    }
                    AUTH_SASL => {
                        if !sasl_offers(payload, SCRAM_MECHANISM) {
                            return reject(
                                SQLSTATE_INVALID_AUTHORIZATION,
                                "server login failed: none of the server's SASL authentication mechanisms are supported",
                            );
                        }
                        let source = backend_scram_source(route, login)?;
                        let nonce = random_nonce()?;
                        let bare = format!("n=,r={nonce}");
                        let initial = format!("n,,{bare}");
                        let mut body = nul_terminated(SCRAM_MECHANISM);
                        body.extend_from_slice(
                            &i32::try_from(initial.len())
                                .map_err(|_| {
                                    login_error(
                                        SQLSTATE_PROTOCOL,
                                        "SCRAM client-first-message is too long",
                                    )
                                })?
                                .to_be_bytes(),
                        );
                        body.extend_from_slice(initial.as_bytes());
                        send(writer, b'p', &body).await?;
                        scram = Some(ScramClient {
                            source,
                            bare,
                            nonce,
                            expected: None,
                            server_final_verified: false,
                        });
                    }
                    AUTH_SASL_CONTINUE => {
                        let Some(state) = scram.as_mut() else {
                            return protocol_error("AuthenticationSASLContinue without SASL start");
                        };
                        let server_first = utf8(payload, "SCRAM server-first-message")?;
                        let (nonce, salt, iterations) =
                            parse_server_first(server_first, &state.nonce)?;
                        let (client_key, server_key) = match &state.source {
                            ScramSource::Password(password) => {
                                let salted =
                                    salted_password_async(password.clone(), salt, iterations)
                                        .await?;
                                scram_keys(&salted)
                            }
                            ScramSource::Keys {
                                client_key,
                                server_key,
                            } => (*client_key, *server_key),
                        };
                        let without_proof = format!("c={},r={nonce}", BASE64.encode("n,,"));
                        let (final_message, expected) = scram_client_final(
                            &client_key,
                            &server_key,
                            &state.bare,
                            server_first,
                            &without_proof,
                        );
                        state.expected = Some(expected);
                        send(writer, b'p', final_message.as_bytes()).await?;
                    }
                    AUTH_SASL_FINAL => {
                        let Some(state) = scram.as_mut() else {
                            return protocol_error("AuthenticationSASLFinal without SASL exchange");
                        };
                        let server_final = utf8(payload, "SCRAM server-final-message")?;
                        verify_scram_server_final(state, server_final)?;
                    }
                    other => {
                        return protocol_error(format!(
                            "unsupported PostgreSQL authentication request {other}"
                        ));
                    }
                }
            }
            b'S' => welcome.push(message),
            b'K' => {
                if !authenticated {
                    return protocol_error("BackendKeyData arrived before AuthenticationOk");
                }
                if backend_key.is_some() {
                    return protocol_error("duplicate BackendKeyData from PostgreSQL");
                }
                let body = frame_body(&message);
                if body.len() != 8 {
                    return protocol_error("malformed BackendKeyData from PostgreSQL");
                }
                backend_key = Some(BackendKeyData {
                    process_id: u32::from_be_bytes(body[..4].try_into().unwrap()),
                    secret_key: u32::from_be_bytes(body[4..].try_into().unwrap()),
                });
            }
            b'N' => {}
            b'Z' => {
                if frame_body(&message) != b"I" {
                    return protocol_error("PostgreSQL is not idle after startup");
                }
                if let Some(query) = route.options.get("connect_query") {
                    run_connect_query(reader, writer, query, &mut welcome).await?;
                } else {
                    welcome.push(message);
                }
                let Some(backend_key) = backend_key else {
                    return protocol_error("PostgreSQL omitted BackendKeyData during startup");
                };
                return Ok(BackendStartup {
                    welcome,
                    backend_key,
                });
            }
            b'E' => return Err(server_error(message)),
            other => {
                return protocol_error(format!(
                    "unexpected PostgreSQL startup message '{}'",
                    other as char
                ));
            }
        }
    }
}

/// Runs the configured query before the backend becomes available to clients.
/// PgBouncer keeps its ParameterStatus messages and ignores the query results.
async fn run_connect_query<R, W>(
    reader: &mut FrameReader<R>,
    writer: &mut W,
    query: &str,
    welcome: &mut Vec<Bytes>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut body = query.as_bytes().to_vec();
    body.push(0);
    send(writer, b'Q', &body).await?;

    loop {
        let Some(message) = reader.read_frame().await? else {
            return reject(
                SQLSTATE_CONNECTION_FAILURE,
                "PostgreSQL closed the connection during connect_query",
            );
        };
        match frame_kind(&message) {
            b'S' => welcome.push(message),
            b'E' => log_connect_query_error(&message),
            b'Z' => {
                if frame_body(&message) != b"I" {
                    return reject(
                        SQLSTATE_CONNECTION_FAILURE,
                        "PostgreSQL is not idle after connect_query",
                    );
                }
                welcome.push(message);
                return Ok(());
            }
            _ => {}
        }
    }
}

fn log_connect_query_error(frame: &[u8]) {
    log(Level::Error, connect_query_error_diagnostic(frame));
}

fn connect_query_error_diagnostic(frame: &[u8]) -> String {
    let (_, message, severity) = error_fields(frame_body(frame));
    match (severity, message) {
        (Some(severity), Some(message)) => {
            format!("S: error while executing exec_on_query: {severity}: {message}")
        }
        _ => "S: error while executing exec_on_query: partial error message, cannot log".to_owned(),
    }
}

fn read_u32(bytes: &[u8]) -> io::Result<u32> {
    match bytes.get(..4) {
        Some(prefix) => Ok(u32::from_be_bytes([
            prefix[0], prefix[1], prefix[2], prefix[3],
        ])),
        None => protocol_error("truncated PostgreSQL authentication request"),
    }
}

fn nul_terminated(text: &str) -> Vec<u8> {
    let mut body = text.as_bytes().to_vec();
    body.push(0);
    body
}

fn cleartext_password(route: &Route) -> io::Result<Vec<u8>> {
    match route.password.as_deref() {
        None | Some("") => reject(
            SQLSTATE_INVALID_PASSWORD,
            "PostgreSQL requested a password but none is configured",
        ),
        Some(password) if is_md5_hash(password) || is_scram_secret(password) => reject(
            SQLSTATE_INVALID_PASSWORD,
            "server login failed: wrong password type",
        ),
        Some(password) => Ok(nul_terminated(password)),
    }
}

fn backend_md5_response(route: &Route, salt: &[u8]) -> io::Result<String> {
    let password = match route.password.as_deref() {
        None | Some("") => {
            return reject(
                SQLSTATE_INVALID_PASSWORD,
                "PostgreSQL requested a password but none is configured",
            );
        }
        Some(password) => password,
    };
    match md5_inner(&route.user, password) {
        Some(inner) => Ok(md5_response(&inner, salt)),
        None => reject(
            SQLSTATE_INVALID_PASSWORD,
            "server login failed: wrong password type",
        ),
    }
}

/// Checks whether a SASL mechanism list (NUL-terminated names, ending with an empty name) offers `mechanism`.
fn sasl_offers(list: &[u8], mechanism: &str) -> bool {
    let mut position = 0;
    while let Some(name) = next_cstring(list, &mut position) {
        if name.is_empty() {
            break;
        }
        if name == mechanism.as_bytes() {
            return true;
        }
    }
    false
}

/// Chooses the proof material for the backend login. A SCRAM secret is used
/// only through pass-through keys from this client login on an unforced route.
fn backend_scram_source(route: &Route, login: &Login) -> io::Result<ScramSource> {
    match route.password.as_deref() {
        None | Some("") => reject(
            SQLSTATE_INVALID_PASSWORD,
            "PostgreSQL requested SCRAM authentication but no password is configured",
        ),
        Some(password) if is_scram_secret(password) => match login.passthrough.get() {
            Some(keys)
                if !route.limits.forced_user
                    && route.user == login.user
                    && keys.user == login.user
                    && keys.secret == password =>
            {
                Ok(ScramSource::Keys {
                    client_key: keys.client_key,
                    server_key: keys.server_key,
                })
            }
            _ => reject(
                SQLSTATE_INVALID_PASSWORD,
                "server login failed: wrong password type",
            ),
        },
        Some(password) if is_md5_hash(password) => reject(
            SQLSTATE_INVALID_PASSWORD,
            "server login failed: wrong password type",
        ),
        Some(password) => Ok(ScramSource::Password(password.to_owned())),
    }
}

/// Parses `r=<nonce>,s=<salt>,i=<iterations>` and checks that the server
/// extended the client nonce.
fn parse_server_first(message: &str, client_nonce: &str) -> io::Result<(String, Vec<u8>, u32)> {
    let mut fields = message.split(',');
    let nonce = fields.next().and_then(|field| field.strip_prefix("r="));
    let salt = fields.next().and_then(|field| field.strip_prefix("s="));
    let iterations = fields.next().and_then(|field| field.strip_prefix("i="));
    let (Some(nonce), Some(salt), Some(iterations)) = (nonce, salt, iterations) else {
        return protocol_error("malformed SCRAM server-first-message");
    };
    if !nonce.starts_with(client_nonce) || nonce.len() == client_nonce.len() {
        return protocol_error("SCRAM server nonce does not extend the client nonce");
    }
    let salt = match BASE64.decode(salt) {
        Ok(salt) => salt,
        Err(_) => return protocol_error("malformed SCRAM salt"),
    };
    let iterations = match iterations.parse::<u32>() {
        Ok(count) if (1..=MAX_SCRAM_ITERATIONS).contains(&count) => count,
        _ => return protocol_error("malformed SCRAM iteration count"),
    };
    Ok((nonce.to_owned(), salt, iterations))
}

fn startup_packet(route: &Route) -> io::Result<Vec<u8>> {
    let mut parameters = Vec::new();
    push_parameter(&mut parameters, "database", &route.database)?;
    for name in [
        "client_encoding",
        "datestyle",
        "timezone",
        "application_name",
    ] {
        if let Some(value) = route.options.get(name) {
            push_parameter(&mut parameters, name, value)?;
        }
    }
    push_parameter(&mut parameters, "user", &route.user)?;
    parameters.push(0);

    let length = u32::try_from(parameters.len() + 8)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "startup packet is too long"))?;
    let mut packet = Vec::with_capacity(length as usize);
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&PROTOCOL_3_0.to_be_bytes());
    packet.extend_from_slice(&parameters);
    Ok(packet)
}

fn push_parameter(output: &mut Vec<u8>, name: &str, value: &str) -> io::Result<()> {
    if name.contains('\0') || value.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "startup parameters cannot contain NUL bytes",
        ));
    }
    output.extend_from_slice(name.as_bytes());
    output.push(0);
    output.extend_from_slice(value.as_bytes());
    output.push(0);
    Ok(())
}

/// Turns a PostgreSQL ErrorResponse into a login error that keeps its frame.
fn server_error(frame: Bytes) -> io::Error {
    let (sqlstate, message, _) = error_fields(frame_body(&frame));
    io::Error::other(LoginError {
        sqlstate: sqlstate.unwrap_or_else(|| SQLSTATE_PROTOCOL.to_owned()),
        message: message.unwrap_or_else(|| "PostgreSQL rejected the startup".to_owned()),
        server_frame: Some(frame),
        silent: false,
    })
}

fn error_fields(body: &[u8]) -> (Option<String>, Option<String>, Option<String>) {
    let mut sqlstate = None;
    let mut message = None;
    let mut severity = None;
    let mut position = 0;
    while let Some(&kind) = body.get(position) {
        if kind == 0 {
            break;
        }
        position += 1;
        let Some(value) = next_cstring(body, &mut position) else {
            break;
        };
        let value = String::from_utf8_lossy(value).into_owned();
        match kind {
            b'S' => severity = Some(value),
            b'C' => sqlstate = Some(value),
            b'M' => message = Some(value),
            _ => {}
        }
    }
    (sqlstate, message, severity)
}

/// Adds the `pgbouncer.*` ParameterStatus frames to a client welcome, before
/// the final `ReadyForQuery` (proto.c `welcome_client`). The caller passes the
/// frames from `Welcome::client_frames`. The admin console does not use this.
pub fn client_welcome(
    welcome: &[Bytes],
    pool_mode: &str,
    max_prepared_statements: usize,
) -> Vec<Bytes> {
    let ready = welcome
        .iter()
        .rposition(|message| frame_kind(message) == b'Z')
        .unwrap_or(welcome.len());
    let mut frames = Vec::with_capacity(welcome.len() + 3);
    frames.extend_from_slice(&welcome[..ready]);
    frames.extend(pgbouncer_parameters(pool_mode, max_prepared_statements));
    frames.extend_from_slice(&welcome[ready..]);
    frames
}

fn pgbouncer_parameters(pool_mode: &str, max_prepared_statements: usize) -> Vec<Bytes> {
    vec![
        status_frame("pgbouncer.version", env!("CARGO_PKG_VERSION")),
        status_frame(
            "pgbouncer.max_prepared_statements",
            &max_prepared_statements.to_string(),
        ),
        status_frame("pgbouncer.pool_mode", pool_mode),
    ]
}

fn status_frame(name: &str, value: &str) -> Bytes {
    let mut body = nul_terminated(name);
    body.extend_from_slice(&nul_terminated(value));
    frame(b'S', &body).expect("parameter status fits in a frame")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_PASSWORD: &str = "pencil";
    const RFC_SALT: &str = "W22ZaJ0SNY7soEsUEjb6gQ==";
    const RFC_CLIENT_FIRST_BARE: &str = "n=user,r=rOprNGfwEbeRWgbNEkqO";
    const RFC_SERVER_FIRST: &str =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const RFC_WITHOUT_PROOF: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    const RFC_PROOF: &str = "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const RFC_SERVER_SIGNATURE: &str = "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

    #[test]
    fn target_attrs_failure_has_a_typed_marker() {
        let error = login_error(SQLSTATE_UNABLE_TO_CONNECT, TARGET_SESSION_ATTRS_FAILURE);
        let other_error = login_error(SQLSTATE_UNABLE_TO_CONNECT, "connect failed");

        assert!(is_target_session_attrs_failure(&error));
        assert!(!is_target_session_attrs_failure(&other_error));
    }

    #[test]
    fn backend_login_retry_only_retries_connectable_server_errors() {
        fn backend_error(sqlstate: &str) -> io::Error {
            io::Error::other(LoginError {
                sqlstate: sqlstate.to_owned(),
                message: "backend rejected startup".to_owned(),
                server_frame: Some(frame(b'E', b"backend error").unwrap()),
                silent: false,
            })
        }

        let local_failure = login_error(SQLSTATE_UNABLE_TO_CONNECT, "connect failed");
        let hba_failure = backend_error(SQLSTATE_INVALID_AUTHORIZATION);

        assert!(is_retryable_backend_login_failure(&local_failure));
        assert!(is_retryable_backend_login_failure(&io::Error::new(
            io::ErrorKind::ConnectionRefused,
            "connect failed",
        )));
        assert!(is_retryable_backend_login_failure(&backend_error(
            SQLSTATE_CANNOT_CONNECT_NOW
        )));
        assert!(!is_retryable_backend_login_failure(&backend_error(
            SQLSTATE_INVALID_PASSWORD
        )));
        assert!(!is_retryable_backend_login_failure(&hba_failure));
        assert!(has_backend_error_response(&hba_failure));
        assert!(!has_backend_error_response(&local_failure));
    }

    #[test]
    fn dns_lookup_failure_has_a_stable_marker() {
        let error = dns_lookup_failure(io::Error::new(
            io::ErrorKind::NotFound,
            "name does not resolve",
        ));

        assert_eq!(
            error.to_string(),
            "server DNS lookup failed: name does not resolve"
        );
    }

    #[tokio::test]
    async fn scram_client_matches_rfc_7677_vector() {
        let salt = BASE64.decode(RFC_SALT).unwrap();
        let salted = salted_password_async(RFC_PASSWORD.to_owned(), salt, 4096)
            .await
            .unwrap();
        let (client_key, server_key) = scram_keys(&salted);
        let (final_message, expected) = scram_client_final(
            &client_key,
            &server_key,
            RFC_CLIENT_FIRST_BARE,
            RFC_SERVER_FIRST,
            RFC_WITHOUT_PROOF,
        );

        assert_eq!(final_message, format!("{RFC_WITHOUT_PROOF},p={RFC_PROOF}"));
        assert_eq!(BASE64.encode(expected), RFC_SERVER_SIGNATURE);
    }

    #[test]
    fn backend_scram_requires_verified_server_final_before_authentication_ok() {
        let expected = BASE64.decode(RFC_SERVER_SIGNATURE).unwrap();
        let expected = expected.try_into().unwrap();
        let mut state = ScramClient {
            source: ScramSource::Keys {
                client_key: [0; 32],
                server_key: [0; 32],
            },
            bare: String::new(),
            nonce: String::new(),
            expected: Some(expected),
            server_final_verified: false,
        };

        assert!(require_scram_server_final(Some(&state)).is_err());
        verify_scram_server_final(&mut state, &format!("v={RFC_SERVER_SIGNATURE}")).unwrap();
        require_scram_server_final(Some(&state)).unwrap();
    }

    #[test]
    fn scram_server_accepts_rfc_7677_proof_and_rejects_wrong_password() {
        let salt = BASE64.decode(RFC_SALT).unwrap();
        let secret = ScramSecret::derive(RFC_PASSWORD, salt.clone(), 4096).unwrap();
        let auth_message =
            format!("{RFC_CLIENT_FIRST_BARE},{RFC_SERVER_FIRST},{RFC_WITHOUT_PROOF}");
        let proof = decode_key(RFC_PROOF).unwrap();
        let (_, server_signature) =
            scram_server_check(&secret, auth_message.as_bytes(), &proof).unwrap();
        assert_eq!(BASE64.encode(server_signature), RFC_SERVER_SIGNATURE);

        let wrong = ScramSecret::derive("not-pencil", salt, 4096).unwrap();
        assert!(scram_server_check(&wrong, auth_message.as_bytes(), &proof).is_none());
    }

    #[test]
    fn scram_secret_round_trips_through_parse() {
        let text = "SCRAM-SHA-256$4096:D76gvGUVj9Z4DNiGoabOBg==$RukL0Xo3Ql/2F9FsD7mcQ3GATG2fD3PA71qY1JagGDs=:BhKUwyyivFm7Tq2jDJVXSVRbRDgTWyBilZKgg6DDuYU=";
        let secret = ScramSecret::parse(text).unwrap();
        assert_eq!(secret.iterations, 4096);
        assert_eq!(
            secret.salt,
            BASE64.decode("D76gvGUVj9Z4DNiGoabOBg==").unwrap()
        );
        assert!(ScramSecret::parse("SCRAM-SHA-256$0:AAAA$AAAA:AAAA").is_none());
    }

    #[test]
    fn md5_inner_matches_the_stored_auth_file_hash() {
        // test/userlist.txt stores muser1 with password "foo" as an MD5 hash.
        let inner = md5_inner("muser1", "foo").unwrap();
        assert_eq!(format!("md5{inner}"), "md5ab8b744ff66bee42dc47bae34ca17959");
        assert_eq!(
            md5_inner("muser1", "md5ab8b744ff66bee42dc47bae34ca17959").unwrap(),
            inner
        );
        assert!(md5_inner("muser1", "SCRAM-SHA-256$4096:AAAA$AAAA:AAAA").is_none());
    }

    #[test]
    fn options_follow_client_c_grammar() {
        assert_eq!(
            parse_options("  -c    datestyle=German,\\ YMD").unwrap(),
            vec![("datestyle".to_owned(), "German, YMD".to_owned())]
        );
        assert_eq!(
            parse_options("-ctimezone=Europe/Lisbon  --datestyle=German,\\ YMD").unwrap(),
            vec![
                ("timezone".to_owned(), "Europe/Lisbon".to_owned()),
                ("datestyle".to_owned(), "German, YMD".to_owned()),
            ]
        );
        assert_eq!(
            parse_options(
                "-c t\\imezone=\\E\\u\\r\\o\\pe/Lisbon  -c    dat\\estyle\\=\\Ge\\rman,\\ YMD"
            )
            .unwrap(),
            vec![
                ("timezone".to_owned(), "Europe/Lisbon".to_owned()),
                ("datestyle".to_owned(), "German, YMD".to_owned()),
            ]
        );
        assert_eq!(
            parse_options("-c search_path=\"Foo\"").unwrap(),
            vec![("search_path".to_owned(), "\"Foo\"".to_owned())]
        );
        assert!(parse_options("-d").is_err());
        assert!(parse_options("-c timezone").is_err());
        assert_eq!(
            parse_options("-c=").unwrap(),
            vec![(String::new(), String::new())]
        );
    }

    fn tracking_from(options: &[(&str, &str)]) -> Tracking {
        let options = options
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        Tracking::from_options(&options).unwrap()
    }

    #[test]
    fn policy_orders_ignore_then_tracked_then_options_rule() {
        let tracking = tracking_from(&[
            (
                "ignore_startup_parameters",
                "extra_float_digits search_path",
            ),
            ("track_extra_parameters", "enable_seqscan"),
        ]);
        assert_eq!(
            classify(&tracking, "extra_float_digits", false),
            Classification::Ignored
        );
        assert_eq!(
            classify(&tracking, "search_path", true),
            Classification::Ignored
        );
        assert_eq!(
            classify(&tracking, "DateStyle", false),
            Classification::Tracked
        );
        assert_eq!(
            classify(&tracking, "enable_seqscan", true),
            Classification::Tracked
        );
        assert_eq!(
            classify(&tracking, "enable_seqscan_x", false),
            Classification::Unsupported
        );
        assert_eq!(
            classify(&tracking, "enable_nestloop", true),
            Classification::Unsupported
        );

        let ignore_options = tracking_from(&[("ignore_startup_parameters", "options")]);
        assert_eq!(
            classify(&ignore_options, "enable_nestloop", true),
            Classification::Ignored
        );
        assert_eq!(
            classify(&ignore_options, "enable_nestloop", false),
            Classification::Unsupported
        );
    }

    #[test]
    fn application_name_is_tracked_at_top_level_even_when_ignored() {
        let tracking = tracking_from(&[("ignore_startup_parameters", "application_name")]);
        assert_eq!(
            classify(&tracking, "application_name", false),
            Classification::Tracked
        );
        assert_eq!(
            classify(&tracking, "application_name", true),
            Classification::Ignored
        );
    }

    #[test]
    fn pgbouncer_parameters_report_pool_settings() {
        let frames = pgbouncer_parameters("transaction", 200);
        let values: Vec<(String, String)> = frames
            .iter()
            .map(|frame| {
                let (name, value) = parameter_status(frame).unwrap();
                (
                    String::from_utf8_lossy(name).into_owned(),
                    String::from_utf8_lossy(value).into_owned(),
                )
            })
            .collect();
        assert_eq!(values[0].0, "pgbouncer.version");
        assert_eq!(values[0].1, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            values[1],
            (
                "pgbouncer.max_prepared_statements".to_owned(),
                "200".to_owned()
            )
        );
        assert_eq!(
            values[2],
            ("pgbouncer.pool_mode".to_owned(), "transaction".to_owned())
        );
    }

    #[test]
    fn client_frame_maps_login_errors_and_io_closes() {
        let error = login_error("28P01", "password authentication failed");
        let frame = client_frame(&error).unwrap();
        assert_eq!(frame_kind(&frame), b'E');
        let (sqlstate, message, _) = error_fields(frame_body(&frame));
        assert_eq!(sqlstate.as_deref(), Some("28P01"));
        assert_eq!(message.as_deref(), Some("password authentication failed"));

        let eof = io::Error::new(io::ErrorKind::UnexpectedEof, "closed");
        assert!(client_frame(&eof).is_none());
    }

    #[test]
    fn connect_query_error_diagnostic_includes_server_severity_and_message() {
        let error = crate::protocol::error_response("22023", "invalid connect query");
        assert_eq!(
            connect_query_error_diagnostic(&error),
            "S: error while executing exec_on_query: ERROR: invalid connect query"
        );
    }

    #[tokio::test]
    async fn connect_query_must_leave_backend_idle() {
        for status in [b'T', b'E'] {
            let ready = frame(b'Z', &[status]).unwrap();
            let mut reader = FrameReader::new(&ready[..]);
            let mut welcome = Vec::new();
            let error =
                run_connect_query(&mut reader, &mut tokio::io::sink(), "BEGIN", &mut welcome)
                    .await
                    .unwrap_err();
            assert!(error.to_string().contains("not idle after connect_query"));
            assert!(welcome.is_empty());
        }
    }

    #[tokio::test]
    async fn read_login_answers_ssl_and_keeps_admin_identity_from_options() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _, duplex};

        let (mut client, server) = duplex(4096);
        let mut server: BoxStream = Box::new(server);
        let ssl = [0, 0, 0, 8, 4, 210, 22, 47];
        let mut startup = Vec::new();
        let parameters =
            b"user\0alice\0database\0appdb\0options\0-c DateStyle=ISO\0application_name\0worker\0\0";
        startup.extend_from_slice(&((8 + parameters.len()) as u32).to_be_bytes());
        startup.extend_from_slice(&PROTOCOL_3_0.to_be_bytes());
        startup.extend_from_slice(parameters);

        let driver = async {
            client.write_all(&ssl).await.unwrap();
            let mut answer = [0; 1];
            client.read_exact(&mut answer).await.unwrap();
            assert_eq!(&answer, b"N");
            client.write_all(&startup).await.unwrap();
        };
        let (login, ()) = tokio::join!(read_login(&mut server), driver);
        let login = login.unwrap();

        assert_eq!(login.user, "alice");
        assert_eq!(login.database, "appdb");
        assert_eq!(
            login.params.get("datestyle").map(String::as_str),
            Some("ISO")
        );
        assert_eq!(
            login.params.get("application_name").map(String::as_str),
            Some("worker")
        );
        assert!(login.option_params.contains("datestyle"));
        assert!(!login.option_params.contains("application_name"));
    }

    #[tokio::test]
    async fn read_login_rejects_replication_requests_needing_dedicated_streams() {
        for value in ["database", "true", "t", "yes", "y", "on", "1"] {
            let error = read_login_with_replication(value)
                .await
                .expect_err("replication requires a dedicated backend stream");
            let response = client_frame(&error).expect("login failure sends an ErrorResponse");
            assert_eq!(
                error_fields(frame_body(&response)).0.as_deref(),
                Some(SQLSTATE_FEATURE_NOT_SUPPORTED),
                "replication={value}"
            );
        }
    }

    #[tokio::test]
    async fn read_login_accepts_false_like_replication_values() {
        for value in ["", "false", "f", "no", "n", "off", "of", "0"] {
            assert!(
                read_login_with_replication(value).await.is_ok(),
                "replication={value}"
            );
        }
    }

    #[test]
    fn target_session_attrs_match_reported_primary_and_standby_state() {
        let read_only_primary = [
            status_frame("in_hot_standby", "off"),
            status_frame("default_transaction_read_only", "on"),
        ];
        assert!(target_session_attrs_matches(
            TargetSessionAttrs::Any,
            &read_only_primary
        ));
        assert!(target_session_attrs_matches(
            TargetSessionAttrs::ReadOnly,
            &read_only_primary
        ));
        assert!(target_session_attrs_matches(
            TargetSessionAttrs::Primary,
            &read_only_primary
        ));
        assert!(!target_session_attrs_matches(
            TargetSessionAttrs::ReadWrite,
            &read_only_primary
        ));
        assert!(!target_session_attrs_matches(
            TargetSessionAttrs::Standby,
            &read_only_primary
        ));

        let writable_standby = [
            status_frame("in_hot_standby", "on"),
            status_frame("default_transaction_read_only", "off"),
        ];
        assert!(target_session_attrs_matches(
            TargetSessionAttrs::ReadOnly,
            &writable_standby
        ));
        assert!(target_session_attrs_matches(
            TargetSessionAttrs::Standby,
            &writable_standby
        ));
        assert!(!target_session_attrs_matches(
            TargetSessionAttrs::Primary,
            &writable_standby
        ));
        assert!(!target_session_attrs_matches(
            TargetSessionAttrs::ReadWrite,
            &writable_standby
        ));
    }

    #[test]
    fn target_session_attrs_reject_missing_or_unknown_status_values() {
        assert!(target_session_attrs_matches(TargetSessionAttrs::Any, &[]));
        assert!(!target_session_attrs_matches(
            TargetSessionAttrs::Primary,
            &[]
        ));
        assert!(!target_session_attrs_matches(
            TargetSessionAttrs::ReadWrite,
            &[]
        ));

        let unknown_status = [
            status_frame("in_hot_standby", "unknown"),
            status_frame("default_transaction_read_only", "off"),
        ];
        assert!(!target_session_attrs_matches(
            TargetSessionAttrs::ReadOnly,
            &unknown_status
        ));
    }

    async fn read_login_with_replication(value: &str) -> io::Result<Login> {
        use tokio::io::AsyncWriteExt as _;
        use tokio::io::duplex;

        let (mut client, server) = duplex(4096);
        let mut server: BoxStream = Box::new(server);
        let parameters = format!("user\0alice\0database\0appdb\0replication\0{value}\0\0");
        let mut startup = Vec::new();
        startup.extend_from_slice(&((8 + parameters.len()) as u32).to_be_bytes());
        startup.extend_from_slice(&PROTOCOL_3_0.to_be_bytes());
        startup.extend_from_slice(parameters.as_bytes());

        let driver = async {
            client.write_all(&startup).await.unwrap();
        };
        let (login, ()) = tokio::join!(read_login(&mut server), driver);
        login
    }

    #[tokio::test]
    async fn connect_sends_route_settings_and_runs_connect_query() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let port = address.port();
        let query = "SET default_transaction_read_only=on";
        let peer = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut length = [0; 4];
            stream.read_exact(&mut length).await.unwrap();
            let length = u32::from_be_bytes(length) as usize;
            let mut packet = vec![0; length - 4];
            stream.read_exact(&mut packet).await.unwrap();
            assert_eq!(&packet[..4], &PROTOCOL_3_0.to_be_bytes());
            let fields = parse_startup_fields(&packet[4..]).unwrap();

            let mut startup = Vec::from(frame(b'R', &AUTH_OK.to_be_bytes()).unwrap());
            startup.extend_from_slice(&status_frame("client_encoding", "SQL_ASCII"));
            startup.extend_from_slice(&status_frame("DateStyle", "PostgreSQL, DMY"));
            startup.extend_from_slice(&status_frame("TimeZone", "Europe/Amsterdam"));
            startup.extend_from_slice(&status_frame("application_name", "route-app"));
            startup.extend_from_slice(&status_frame("in_hot_standby", "off"));
            startup.extend_from_slice(&status_frame("default_transaction_read_only", "off"));
            let mut backend_key = 123_u32.to_be_bytes().to_vec();
            backend_key.extend_from_slice(&456_u32.to_be_bytes());
            startup.extend_from_slice(&frame(b'K', &backend_key).unwrap());
            startup.extend_from_slice(&frame(b'Z', b"I").unwrap());
            stream.write_all(&startup).await.unwrap();

            let query = timeout(Duration::from_secs(2), async {
                let mut header = [0; 5];
                stream.read_exact(&mut header).await?;
                let length = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
                let mut body = vec![0; length - 4];
                stream.read_exact(&mut body).await?;
                io::Result::Ok((header[0], body))
            })
            .await
            .ok()
            .and_then(Result::ok);

            if query.is_some() {
                let mut result = Vec::from(frame(b'C', b"SET\0").unwrap());
                result.extend_from_slice(&status_frame("default_transaction_read_only", "on"));
                result.extend_from_slice(&status_frame("TimeZone", "Europe/Rome"));
                result.extend_from_slice(&frame(b'Z', b"I").unwrap());
                stream.write_all(&result).await.unwrap();
            }
            (fields, query)
        });

        let route = Route {
            limits: Default::default(),
            name: "routed_db".to_owned(),
            host: "127.0.0.1".to_owned(),
            database: "backend_db".to_owned(),
            user: "backend_user".to_owned(),
            password: None,
            port,
            hosts: vec![BackendHost {
                host: "127.0.0.1".to_owned(),
                port,
            }],
            load_balance_hosts: LoadBalanceHosts::RoundRobin,
            target_session_attrs: TargetSessionAttrs::ReadOnly,
            pool_size: 1,
            server_login_retry: Duration::from_secs(15),
            server_tls: crate::txn_tls::ServerTlsConfig::load(&HashMap::from([(
                "server_tls_sslmode".to_owned(),
                "disable".to_owned(),
            )]))
            .unwrap(),
            options: HashMap::from([
                ("client_encoding".to_owned(), "SQL_ASCII".to_owned()),
                ("application_name".to_owned(), "route-app".to_owned()),
                ("datestyle".to_owned(), "PostgreSQL, DMY".to_owned()),
                ("timezone".to_owned(), "Europe/Amsterdam".to_owned()),
                ("connect_query".to_owned(), query.to_owned()),
            ]),
        };
        let login = Login {
            user: "frontend_user".to_owned(),
            database: "routed_db".to_owned(),
            params: HashMap::new(),
            option_params: HashSet::new(),
            passthrough: OnceLock::new(),
        };

        let backend = connect(&route, &login, 0).await.unwrap();
        let (fields, query_message) = peer.await.unwrap();

        assert_eq!(fields.user.as_deref(), Some("backend_user"));
        assert_eq!(fields.database.as_deref(), Some("backend_db"));
        assert_eq!(
            fields.params.get("client_encoding").map(String::as_str),
            Some("SQL_ASCII")
        );
        assert_eq!(
            fields.params.get("application_name").map(String::as_str),
            Some("route-app")
        );
        assert_eq!(
            fields.params.get("datestyle").map(String::as_str),
            Some("PostgreSQL, DMY")
        );
        assert_eq!(
            fields.params.get("timezone").map(String::as_str),
            Some("Europe/Amsterdam")
        );
        assert_eq!(backend.backend_key.process_id, 123);
        assert_eq!(backend.backend_key.secret_key, 456);
        assert_eq!(
            backend.endpoint,
            BackendEndpoint::Tcp {
                address,
                tls_server_name: "127.0.0.1".to_owned(),
            }
        );
        assert_eq!(backend.local_addr.unwrap().ip(), address.ip());
        assert!(
            backend
                .welcome
                .iter()
                .all(|message| frame_kind(message) != b'K')
        );
        let (kind, query_body) = query_message.expect("connect_query must run after startup");
        assert_eq!(kind, b'Q');
        assert_eq!(query_body, nul_terminated(query));

        let tracking = Tracking::from_options(&HashMap::new()).unwrap();
        let welcome = crate::txn_params::Welcome::from_frames(&tracking, &backend.welcome);
        assert_eq!(welcome.vars().get("TimeZone"), Some(&b"Europe/Rome"[..]));
    }

    #[tokio::test]
    async fn read_startup_returns_cancel_key_from_cancel_request() {
        let (mut client, server) = tokio::io::duplex(64);
        let mut server: BoxStream = Box::new(server);
        let reader = tokio::spawn(async move { read_startup(&mut server).await });
        let mut packet = Vec::from(16_u32.to_be_bytes());
        packet.extend_from_slice(&CANCEL_REQUEST.to_be_bytes());
        packet.extend_from_slice(&0x1234_5678_u32.to_be_bytes());
        packet.extend_from_slice(&0x9abc_def0_u32.to_be_bytes());
        client.write_all(&packet).await.unwrap();

        assert!(matches!(
            reader.await.unwrap().unwrap(),
            Startup::Cancel(crate::txn_cancel::CancelKey {
                process_id: 0x1234_5678,
                secret_key: 0x9abc_def0,
            })
        ));
    }
}
