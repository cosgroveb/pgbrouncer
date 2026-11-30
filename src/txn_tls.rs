//! PostgreSQL TLS setup for outbound backend and cancellation connections.

use openssl::pkey::{PKey, Private};
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslVerifyMode, SslVersion,
};
use openssl::x509::X509;
use openssl::x509::verify::X509CheckFlags;
use sha2::{Digest, Sha256};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use zeroize::Zeroize;

use crate::tcp_socket_options::TcpSocketOptions;
use crate::transaction::BoxStream;
use crate::txn_config::Route;

const SSL_REQUEST: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];

const TLS_10: u8 = 1 << 0;
const TLS_11: u8 = 1 << 1;
const TLS_12: u8 = 1 << 2;
const TLS_13: u8 = 1 << 3;
const TLS_ALL: u8 = TLS_10 | TLS_11 | TLS_12 | TLS_13;
const TLS_SECURE: u8 = TLS_12 | TLS_13;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SslMode {
    Disable,
    Allow,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

impl SslMode {
    fn parse(options: &std::collections::HashMap<String, String>) -> io::Result<Self> {
        match options
            .get("server_tls_sslmode")
            .map_or("prefer", String::as_str)
        {
            "disable" => Ok(Self::Disable),
            "allow" => Ok(Self::Allow),
            "prefer" => Ok(Self::Prefer),
            "require" => Ok(Self::Require),
            "verify-ca" => Ok(Self::VerifyCa),
            "verify-full" => Ok(Self::VerifyFull),
            value => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid server_tls_sslmode: {value}"),
            )),
        }
    }

    pub fn permits_plaintext(self) -> bool {
        matches!(self, Self::Allow | Self::Prefer)
    }

    fn verifies_certificate(self) -> bool {
        matches!(self, Self::VerifyCa | Self::VerifyFull)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TlsProtocols(u8);

impl TlsProtocols {
    fn parse(value: &str) -> io::Result<Self> {
        let mut protocols = 0;
        for token in value.split([',', ':']) {
            let token = token.trim_start_matches([' ', '\t']);
            let (negate, name) = match token.strip_prefix('!') {
                Some(name) => (true, name),
                None => (false, token),
            };
            let bitset = match name.to_ascii_lowercase().as_str() {
                "all" | "tlsv1" => TLS_ALL,
                "default" | "secure" => TLS_SECURE,
                "tlsv1.0" => TLS_10,
                "tlsv1.1" => TLS_11,
                "tlsv1.2" => TLS_12,
                "tlsv1.3" => TLS_13,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("invalid server_tls_protocols token: {name}"),
                    ));
                }
            };
            if negate {
                if protocols == 0 {
                    protocols = TLS_ALL;
                }
                protocols &= !bitset;
            } else {
                protocols |= bitset;
            }
        }
        Ok(Self(protocols))
    }

    fn bounds(self) -> Option<(SslVersion, SslVersion)> {
        let minimum = if self.0 & TLS_10 != 0 {
            SslVersion::TLS1
        } else if self.0 & TLS_11 != 0 {
            SslVersion::TLS1_1
        } else if self.0 & TLS_12 != 0 {
            SslVersion::TLS1_2
        } else if self.0 & TLS_13 != 0 {
            SslVersion::TLS1_3
        } else {
            return None;
        };
        let maximum = if self.0 & TLS_13 != 0 {
            SslVersion::TLS1_3
        } else if self.0 & TLS_12 != 0 {
            SslVersion::TLS1_2
        } else if self.0 & TLS_11 != 0 {
            SslVersion::TLS1_1
        } else {
            SslVersion::TLS1
        };
        Some((minimum, maximum))
    }

    fn disabled_options(self) -> SslOptions {
        let mut disabled = SslOptions::NO_SSLV2 | SslOptions::NO_SSLV3;
        if self.0 & TLS_10 == 0 {
            disabled |= SslOptions::NO_TLSV1;
        }
        if self.0 & TLS_11 == 0 {
            disabled |= SslOptions::NO_TLSV1_1;
        }
        if self.0 & TLS_12 == 0 {
            disabled |= SslOptions::NO_TLSV1_2;
        }
        if self.0 & TLS_13 == 0 {
            disabled |= SslOptions::NO_TLSV1_3;
        }
        disabled
    }
}

/// Parsed TLS settings and loaded certificate material for one configuration
/// generation. Routes share this context so file changes take effect only after reload.
pub struct ServerTlsConfig {
    mode: SslMode,
    context: Option<Arc<SslContext>>,
    fingerprint: [u8; 32],
}

impl std::fmt::Debug for ServerTlsConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ServerTlsConfig")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

impl ServerTlsConfig {
    /// Reads and validates the TLS material that backend connections use.
    pub fn load(options: &std::collections::HashMap<String, String>) -> io::Result<Arc<Self>> {
        let mode = SslMode::parse(options)?;
        let protocols = TlsProtocols::parse(
            options
                .get("server_tls_protocols")
                .map_or("secure", String::as_str),
        )?;
        let ciphers = setting_value(options, "server_tls_ciphers");
        let ciphers13 = setting_value(options, "server_tls13_ciphers");
        let mut fingerprint = Sha256::new();
        hash_field(
            &mut fingerprint,
            "server_tls_sslmode",
            mode_name(mode).as_bytes(),
        );
        hash_field(&mut fingerprint, "server_tls_protocols", &[protocols.0]);
        hash_field(
            &mut fingerprint,
            "server_tls_ciphers",
            ciphers.unwrap_or_default().as_bytes(),
        );
        hash_field(
            &mut fingerprint,
            "server_tls13_ciphers",
            ciphers13.unwrap_or_default().as_bytes(),
        );
        validate_cipher_settings(ciphers, ciphers13)?;

        if mode == SslMode::Disable {
            return Ok(Arc::new(Self {
                mode,
                context: None,
                fingerprint: fingerprint.finalize().into(),
            }));
        }

        let roots = load_roots(options, &mut fingerprint)?;
        let client_identity = load_client_identity(options, &mut fingerprint)?;
        let context =
            build_client_context(mode, protocols, roots, client_identity, ciphers, ciphers13)?;
        Ok(Arc::new(Self {
            mode,
            context: context.map(Arc::new),
            fingerprint: fingerprint.finalize().into(),
        }))
    }

    pub fn mode(&self) -> SslMode {
        self.mode
    }

    fn context(&self) -> Option<&SslContext> {
        self.context.as_deref()
    }

    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }
}

/// Connects to one selected backend address, negotiates PostgreSQL TLS, and
/// returns the stream plus the actual peer and local socket addresses.
pub async fn connect_tcp(
    address: SocketAddr,
    tls_server_name: &str,
    route: &Route,
    connected: &mut bool,
) -> io::Result<(BoxStream, SocketAddr, SocketAddr)> {
    *connected = false;
    let mut stream = TcpStream::connect(address).await?;
    *connected = true;
    TcpSocketOptions::from_options(&route.options)?.apply_stream(&stream)?;
    stream.set_nodelay(true)?;
    let peer_addr = stream.peer_addr()?;
    let local_addr = stream.local_addr()?;
    let mode = route.server_tls.mode();
    if mode == SslMode::Disable {
        return Ok((Box::new(stream), peer_addr, local_addr));
    }

    stream.write_all(&SSL_REQUEST).await?;
    stream.flush().await?;
    let mut response = [0; 1];
    stream.read_exact(&mut response).await?;

    let stream: BoxStream = match response[0] {
        b'S' => {
            let context = route.server_tls.context().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::Unsupported,
                    "server_tls_protocols enables no TLS version",
                )
            })?;
            let mut ssl = Ssl::new(context).map_err(tls_config_error)?;
            if tls_server_name.as_bytes().contains(&0) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "PostgreSQL TLS server name contains a NUL byte",
                ));
            }
            let host_ip = tls_server_name.parse::<IpAddr>();
            if host_ip.is_err() {
                ssl.set_hostname(tls_server_name)
                    .map_err(tls_config_error)?;
            }
            if mode == SslMode::VerifyFull {
                let verify_param = ssl.param_mut();
                verify_param.set_hostflags(X509CheckFlags::NO_PARTIAL_WILDCARDS);
                match host_ip {
                    Ok(ip) => verify_param.set_ip(ip),
                    Err(_) => verify_param.set_host(tls_server_name),
                }
                .map_err(tls_config_error)?;
            }
            let mut tls_stream = SslStream::new(ssl, stream).map_err(tls_config_error)?;
            Pin::new(&mut tls_stream)
                .connect()
                .await
                .map_err(tls_handshake_error)?;
            Box::new(tls_stream)
        }
        b'N' if mode.permits_plaintext() => Box::new(stream),
        b'N' => {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "PostgreSQL server refused TLS",
            ));
        }
        other => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid PostgreSQL SSLRequest response: {other:#04x}"),
            ));
        }
    };

    Ok((stream, peer_addr, local_addr))
}

fn build_client_context(
    mode: SslMode,
    protocols: TlsProtocols,
    roots: Option<Vec<X509>>,
    identity: Option<ClientIdentity>,
    ciphers: Option<&str>,
    ciphers13: Option<&str>,
) -> io::Result<Option<SslContext>> {
    let Some((minimum, maximum)) = protocols.bounds() else {
        return Ok(None);
    };

    let mut builder = SslContextBuilder::new(SslMethod::tls_client()).map_err(tls_config_error)?;
    builder.set_options(protocols.disabled_options());
    builder
        .set_min_proto_version(Some(minimum))
        .map_err(tls_config_error)?;
    builder
        .set_max_proto_version(Some(maximum))
        .map_err(tls_config_error)?;
    apply_cipher_settings(&mut builder, ciphers, ciphers13)?;

    if mode.verifies_certificate() {
        builder.set_verify(SslVerifyMode::PEER);
        builder.set_verify_depth(6);
        match roots {
            Some(roots) => {
                for root in roots {
                    builder
                        .cert_store_mut()
                        .add_cert(root)
                        .map_err(tls_config_error)?;
                }
            }
            None => builder
                .set_default_verify_paths()
                .map_err(tls_config_error)?,
        }
    } else {
        builder.set_verify(SslVerifyMode::NONE);
    }

    if let Some(identity) = identity {
        let mut certs = identity.certificates.into_iter();
        let leaf = certs.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "server TLS certificate file contains no certificates",
            )
        })?;
        builder.set_certificate(&leaf).map_err(tls_config_error)?;
        builder
            .set_private_key(&identity.key)
            .map_err(tls_config_error)?;
        for certificate in certs {
            builder
                .add_extra_chain_cert(certificate)
                .map_err(tls_config_error)?;
        }
        builder.check_private_key().map_err(tls_config_error)?;
    }

    Ok(Some(builder.build()))
}

fn validate_cipher_settings(ciphers: Option<&str>, ciphers13: Option<&str>) -> io::Result<()> {
    if ciphers.is_none() && ciphers13.is_none() {
        return Ok(());
    }
    let mut builder = SslContextBuilder::new(SslMethod::tls_client()).map_err(tls_config_error)?;
    apply_cipher_settings(&mut builder, ciphers, ciphers13)
}

fn apply_cipher_settings(
    builder: &mut SslContextBuilder,
    ciphers: Option<&str>,
    ciphers13: Option<&str>,
) -> io::Result<()> {
    if let Some(ciphers) = ciphers
        && !["default", "secure", "normal", "fast"]
            .iter()
            .any(|alias| ciphers.eq_ignore_ascii_case(alias))
    {
        builder.set_cipher_list(ciphers).map_err(tls_config_error)?;
    }
    if let Some(ciphers13) = ciphers13 {
        builder
            .set_ciphersuites(ciphers13)
            .map_err(tls_config_error)?;
    }
    Ok(())
}

struct ClientIdentity {
    certificates: Vec<X509>,
    key: PKey<Private>,
}

fn load_client_identity(
    options: &std::collections::HashMap<String, String>,
    fingerprint: &mut Sha256,
) -> io::Result<Option<ClientIdentity>> {
    let cert_path = setting_path(options, "server_tls_cert_file");
    let key_path = setting_path(options, "server_tls_key_file");
    match (cert_path, key_path) {
        (None, None) => {
            hash_field(fingerprint, "server_tls_cert_file", b"");
            hash_field(fingerprint, "server_tls_key_file", b"");
            Ok(None)
        }
        (Some(cert_path), Some(key_path)) => {
            let cert_bytes = read_file(cert_path, "server TLS certificate")?;
            hash_setting_and_file(fingerprint, "server_tls_cert_file", cert_path, &cert_bytes);
            let certificates = read_certificates(&cert_bytes, cert_path, "server TLS certificate")?;
            let mut key_bytes = read_file(key_path, "server TLS key")?;
            hash_setting_and_file(fingerprint, "server_tls_key_file", key_path, &key_bytes);
            let key_result = PKey::private_key_from_pem(&key_bytes).map_err(tls_config_error);
            key_bytes.zeroize();
            let key = key_result?;
            let leaf = certificates.first().ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    "server TLS certificate file contains no certificates",
                )
            })?;
            let public_key = leaf.public_key().map_err(tls_config_error)?;
            if !public_key.public_eq(&key) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "server TLS key does not match the certificate",
                ));
            }
            Ok(Some(ClientIdentity { certificates, key }))
        }
        (Some(cert_path), None) => {
            let cert_bytes = read_file(cert_path, "server TLS certificate")?;
            hash_setting_and_file(fingerprint, "server_tls_cert_file", cert_path, &cert_bytes);
            let _ = read_certificates(&cert_bytes, cert_path, "server TLS certificate")?;
            hash_field(fingerprint, "server_tls_key_file", b"");
            Ok(None)
        }
        (None, Some(key_path)) => {
            let mut key_bytes = read_file(key_path, "server TLS key")?;
            hash_field(fingerprint, "server_tls_cert_file", b"");
            hash_setting_and_file(fingerprint, "server_tls_key_file", key_path, &key_bytes);
            let key_result = PKey::private_key_from_pem(&key_bytes).map_err(tls_config_error);
            key_bytes.zeroize();
            let _ = key_result?;
            Ok(None)
        }
    }
}

fn load_roots(
    options: &std::collections::HashMap<String, String>,
    fingerprint: &mut Sha256,
) -> io::Result<Option<Vec<X509>>> {
    let Some(path) = setting_path(options, "server_tls_ca_file") else {
        hash_field(fingerprint, "server_tls_ca_file", b"system-default-roots");
        return Ok(None);
    };
    let ca_bytes = read_file(path, "server TLS CA")?;
    hash_setting_and_file(fingerprint, "server_tls_ca_file", path, &ca_bytes);
    let certificates = read_certificates(&ca_bytes, path, "server TLS CA")?;
    if certificates.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "server TLS CA file {} contains no certificates",
                path.display()
            ),
        ));
    }
    Ok(Some(certificates))
}

fn read_certificates(contents: &[u8], path: &Path, description: &str) -> io::Result<Vec<X509>> {
    X509::stack_from_pem(contents).map_err(|error| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "could not parse {description} file {}: {error}",
                path.display()
            ),
        )
    })
}

fn setting_path<'a>(
    options: &'a std::collections::HashMap<String, String>,
    name: &str,
) -> Option<&'a Path> {
    options
        .get(name)
        .filter(|value| !value.is_empty() && value.as_str() != "<empty>")
        .map(Path::new)
}

fn setting_value<'a>(
    options: &'a std::collections::HashMap<String, String>,
    name: &str,
) -> Option<&'a str> {
    options
        .get(name)
        .filter(|value| !value.is_empty() && value.as_str() != "<empty>")
        .map(String::as_str)
}

fn read_file(path: &Path, description: &str) -> io::Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "could not read {description} file {}: {error}",
                path.display()
            ),
        )
    })
}

fn tls_config_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!("invalid PostgreSQL TLS configuration: {error}"),
    )
}

fn tls_handshake_error(error: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("PostgreSQL TLS handshake failed: {error}"))
}

fn mode_name(mode: SslMode) -> &'static str {
    match mode {
        SslMode::Disable => "disable",
        SslMode::Allow => "allow",
        SslMode::Prefer => "prefer",
        SslMode::Require => "require",
        SslMode::VerifyCa => "verify-ca",
        SslMode::VerifyFull => "verify-full",
    }
}

fn hash_field(hasher: &mut Sha256, name: &str, value: &[u8]) {
    hasher.update((name.len() as u64).to_be_bytes());
    hasher.update(name.as_bytes());
    hasher.update((value.len() as u64).to_be_bytes());
    hasher.update(value);
}

fn hash_setting_and_file(hasher: &mut Sha256, name: &str, path: &Path, contents: &[u8]) {
    hash_field(hasher, name, path.to_string_lossy().as_bytes());
    hash_field(hasher, "file_contents", contents);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_names_match_upstream_sets_and_negation() {
        assert_eq!(
            TlsProtocols::parse("secure").unwrap(),
            TlsProtocols(TLS_SECURE)
        );
        assert_eq!(
            TlsProtocols::parse("default").unwrap(),
            TlsProtocols(TLS_SECURE)
        );
        assert_eq!(TlsProtocols::parse("tlsv1").unwrap(), TlsProtocols(TLS_ALL));
        assert_eq!(
            TlsProtocols::parse("all,!tlsv1.0,!tlsv1.1").unwrap(),
            TlsProtocols(TLS_SECURE)
        );
        assert_eq!(
            TlsProtocols::parse("!secure").unwrap(),
            TlsProtocols(TLS_10 | TLS_11)
        );
        assert!(TlsProtocols::parse("tlsv1.4").is_err());
    }

    #[test]
    fn protocol_bounds_and_disabled_flags_preserve_the_selected_set() {
        let secure = TlsProtocols::parse("secure").unwrap();
        assert_eq!(
            secure.bounds(),
            Some((SslVersion::TLS1_2, SslVersion::TLS1_3))
        );
        assert!(secure.disabled_options().contains(SslOptions::NO_TLSV1));
        assert!(secure.disabled_options().contains(SslOptions::NO_TLSV1_1));
        assert!(!secure.disabled_options().contains(SslOptions::NO_TLSV1_2));
        assert!(!secure.disabled_options().contains(SslOptions::NO_TLSV1_3));

        let tls12 = TlsProtocols::parse("tlsv1.2").unwrap();
        assert_eq!(
            tls12.bounds(),
            Some((SslVersion::TLS1_2, SslVersion::TLS1_2))
        );
        assert!(tls12.disabled_options().contains(SslOptions::NO_TLSV1_3));

        let tls13 = TlsProtocols::parse("tlsv1.3").unwrap();
        assert_eq!(
            tls13.bounds(),
            Some((SslVersion::TLS1_3, SslVersion::TLS1_3))
        );
        assert!(tls13.disabled_options().contains(SslOptions::NO_TLSV1_2));

        let no_supported_versions = TlsProtocols::parse("all,!all").unwrap();
        assert_eq!(no_supported_versions.bounds(), None);
    }

    #[test]
    fn invalid_explicit_cipher_lists_fail_snapshot_load() {
        for setting in ["server_tls_ciphers", "server_tls13_ciphers"] {
            let options = std::collections::HashMap::from([(
                setting.to_owned(),
                "NOT_A_SUPPORTED_CIPHER".to_owned(),
            )]);
            assert!(
                ServerTlsConfig::load(&options).is_err(),
                "invalid {setting} value was accepted"
            );
        }
    }
}
