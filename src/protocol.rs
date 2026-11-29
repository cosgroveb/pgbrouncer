use std::io;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

pub const MAX_STARTUP_PACKET: usize = 64 * 1024;
pub const MAX_FRAME_LENGTH: usize = 16 * 1024 * 1024;
const PROTOCOL_VERSION_3: u32 = 196_608;
const SSL_REQUEST: u32 = 80_877_103;
const GSSENC_REQUEST: u32 = 80_877_104;
const CANCEL_REQUEST: u32 = 80_877_102;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StartupProfile {
    pub application_name: Option<Vec<u8>>,
    pub client_encoding: Option<String>,
}

pub enum StartupRequest {
    Cancel,
    Client {
        database: String,
        user: String,
        profile: StartupProfile,
    },
}

pub struct FrameReader<R> {
    reader: R,
    buffer: BytesMut,
}

impl<R> FrameReader<R> {
    pub fn new(reader: R) -> Self {
        Self::with_buffer(reader, BytesMut::with_capacity(8 * 1024))
    }

    pub fn with_buffer(reader: R, buffer: BytesMut) -> Self {
        Self { reader, buffer }
    }

    pub fn buffer_is_empty(&self) -> bool {
        self.buffer.is_empty()
    }
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub async fn read_frame(&mut self) -> io::Result<Option<Bytes>> {
        loop {
            if self.buffer.len() >= 5 {
                let length = u32::from_be_bytes(self.buffer[1..5].try_into().unwrap()) as usize;
                if !(4..=MAX_FRAME_LENGTH).contains(&length) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid PostgreSQL frame length {length}"),
                    ));
                }
                let frame_length = 1 + length;
                if self.buffer.len() >= frame_length {
                    return Ok(Some(self.buffer.split_to(frame_length).freeze()));
                }
            }

            let read = self.reader.read_buf(&mut self.buffer).await?;
            if read == 0 {
                if self.buffer.is_empty() {
                    return Ok(None);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "connection ended in a PostgreSQL frame",
                ));
            }
        }
    }
}

pub async fn read_startup(stream: &mut TcpStream) -> io::Result<StartupRequest> {
    loop {
        let mut length_bytes = [0; 4];
        stream.read_exact(&mut length_bytes).await?;
        let length = u32::from_be_bytes(length_bytes) as usize;
        if !(8..=MAX_STARTUP_PACKET).contains(&length) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid PostgreSQL startup packet length {length}"),
            ));
        }

        let mut packet = vec![0; length - 4];
        stream.read_exact(&mut packet).await?;
        let code = u32::from_be_bytes(packet[..4].try_into().unwrap());
        match code {
            SSL_REQUEST | GSSENC_REQUEST => {
                if length != 8 {
                    return invalid_startup("invalid PostgreSQL encryption probe length");
                }
                stream.write_all(b"N").await?;
            }
            CANCEL_REQUEST => {
                if length != 16 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid PostgreSQL cancel request length",
                    ));
                }
                return Ok(StartupRequest::Cancel);
            }
            PROTOCOL_VERSION_3 => return parse_startup_parameters(&packet[4..]),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("unsupported PostgreSQL protocol code {code}"),
                ));
            }
        }
    }
}

fn parse_startup_parameters(parameters: &[u8]) -> io::Result<StartupRequest> {
    if !parameters.ends_with(&[0, 0]) {
        return invalid_startup("startup parameters are not NUL terminated");
    }

    let mut fields = parameters.split(|byte| *byte == 0);
    let mut values = std::collections::BTreeMap::new();
    loop {
        let Some(key) = fields.next() else {
            return invalid_startup("startup parameters lack a terminator");
        };
        if key.is_empty() {
            if fields.any(|field| !field.is_empty()) {
                return invalid_startup("data follows the startup terminator");
            }
            break;
        }
        let Some(value) = fields.next() else {
            return invalid_startup("startup parameter has no value");
        };
        let key = std::str::from_utf8(key)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid parameter name"))?
            .to_owned();
        if values.insert(key.clone(), value.to_vec()).is_some() {
            return invalid_startup(&format!("duplicate startup parameter {key}"));
        }
    }

    let user = values.remove("user").unwrap_or_default();
    if user.is_empty() {
        return invalid_startup("startup packet requires user");
    }
    let user = String::from_utf8(user)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid user encoding"))?;
    let database = match values.remove("database") {
        Some(database) => String::from_utf8(database)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid database encoding"))?,
        None => user.clone(),
    };
    let application_name = values.remove("application_name");
    let client_encoding = values
        .remove("client_encoding")
        .map(String::from_utf8)
        .transpose()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid client encoding"))?;
    if let Some(name) = values.keys().next() {
        return invalid_startup(&format!("unsupported startup parameter {name}"));
    }

    Ok(StartupRequest::Client {
        database,
        user,
        profile: StartupProfile {
            application_name,
            client_encoding,
        },
    })
}

fn invalid_startup<T>(message: &str) -> io::Result<T> {
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        message.to_owned(),
    ))
}

pub fn startup_packet(user: &str, database: &str, profile: &StartupProfile) -> io::Result<Vec<u8>> {
    let mut parameters = Vec::new();
    append_parameter(&mut parameters, "user", user)?;
    append_parameter(&mut parameters, "database", database)?;
    if let Some(value) = &profile.application_name {
        append_parameter_bytes(&mut parameters, b"application_name", value)?;
    }
    if let Some(value) = &profile.client_encoding {
        append_parameter_bytes(&mut parameters, b"client_encoding", value.as_bytes())?;
    }
    parameters.push(0);

    let length = 4 + 4 + parameters.len();
    let mut packet = Vec::with_capacity(length);
    packet.extend_from_slice(&(length as u32).to_be_bytes());
    packet.extend_from_slice(&PROTOCOL_VERSION_3.to_be_bytes());
    packet.extend_from_slice(&parameters);
    Ok(packet)
}

fn append_parameter(output: &mut Vec<u8>, key: &str, value: &str) -> io::Result<()> {
    append_parameter_bytes(output, key.as_bytes(), value.as_bytes())
}

fn append_parameter_bytes(output: &mut Vec<u8>, key: &[u8], value: &[u8]) -> io::Result<()> {
    if key.contains(&0) || value.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "startup parameters cannot contain NUL bytes",
        ));
    }
    output.extend_from_slice(key);
    output.push(0);
    output.extend_from_slice(value);
    output.push(0);
    Ok(())
}

pub fn frame(kind: u8, body: &[u8]) -> io::Result<Bytes> {
    let length = body.len() + 4;
    if length > MAX_FRAME_LENGTH {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "PostgreSQL frame exceeds the configured maximum",
        ));
    }
    let mut bytes = BytesMut::with_capacity(length + 1);
    bytes.extend_from_slice(&[kind]);
    bytes.extend_from_slice(&(length as u32).to_be_bytes());
    bytes.extend_from_slice(body);
    Ok(bytes.freeze())
}

pub fn frame_kind(frame: &[u8]) -> u8 {
    frame[0]
}

pub fn frame_body(frame: &[u8]) -> &[u8] {
    &frame[5..]
}

pub fn error_response(code: &str, message: &str) -> Bytes {
    let mut body = Vec::new();
    append_error_field(&mut body, b'S', "ERROR");
    append_error_field(&mut body, b'V', "ERROR");
    append_error_field(&mut body, b'C', code);
    append_error_field(&mut body, b'M', message);
    body.push(0);
    frame(b'E', &body).expect("short ErrorResponse is a valid frame")
}

fn append_error_field(body: &mut Vec<u8>, kind: u8, value: &str) {
    body.push(kind);
    body.extend(value.bytes().filter(|byte| *byte != 0));
    body.push(0);
}

pub async fn write_frame<W: AsyncWrite + Unpin>(writer: &mut W, frame: &[u8]) -> io::Result<()> {
    writer.write_all(frame).await
}

pub async fn write_frame_bounded<W: AsyncWrite + Unpin>(
    writer: &mut W,
    frame: &[u8],
    limit: Duration,
) -> io::Result<()> {
    match tokio::time::timeout(limit, writer.write_all(frame)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out forwarding PostgreSQL frame",
        )),
    }
}

pub fn parameter_status(frame: &[u8]) -> Option<(&[u8], &[u8])> {
    if frame_kind(frame) != b'S' {
        return None;
    }
    let body = frame_body(frame);
    let name_end = body.iter().position(|byte| *byte == 0)?;
    let value_end = body[name_end + 1..].iter().position(|byte| *byte == 0)? + name_end + 1;
    Some((&body[..name_end], &body[name_end + 1..value_end]))
}

pub fn command_tag(frame: &[u8]) -> Option<&str> {
    if frame_kind(frame) != b'C' {
        return None;
    }
    let body = frame_body(frame);
    let end = body.iter().position(|byte| *byte == 0)?;
    std::str::from_utf8(&body[..end]).ok()
}

pub fn error_message(frame: &[u8]) -> Option<&str> {
    if frame_kind(frame) != b'E' {
        return None;
    }
    let body = frame_body(frame);
    let mut offset = 0;
    while offset < body.len() {
        let kind = body[offset];
        offset += 1;
        if kind == 0 {
            break;
        }
        let end = body[offset..].iter().position(|byte| *byte == 0)? + offset;
        if kind == b'M' {
            return std::str::from_utf8(&body[offset..end]).ok();
        }
        offset = end + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncWriteExt, duplex};

    #[test]
    fn startup_defaults_database_to_user() {
        let StartupRequest::Client {
            database,
            user,
            profile,
        } = parse_startup_parameters(b"user\0alice\0\0").unwrap()
        else {
            panic!("startup packet was parsed as a cancel request");
        };

        assert_eq!(database, "alice");
        assert_eq!(user, "alice");
        assert_eq!(profile, StartupProfile::default());
    }

    #[test]
    fn startup_requires_an_empty_final_parameter_key() {
        assert!(parse_startup_parameters(b"user\0alice\0").is_err());
    }

    #[test]
    fn startup_keeps_supported_profile_parameters() {
        let StartupRequest::Client { profile, .. } = parse_startup_parameters(
            b"user\0alice\0database\0appdb\0application_name\0worker\0client_encoding\0UTF8\0\0",
        )
        .unwrap() else {
            panic!("startup packet was parsed as a cancel request");
        };

        assert_eq!(profile.application_name.as_deref(), Some(&b"worker"[..]));
        assert_eq!(profile.client_encoding.as_deref(), Some("UTF8"));
    }

    #[test]
    fn startup_preserves_application_name_bytes_for_client_encoding() {
        let StartupRequest::Client { profile, .. } = parse_startup_parameters(
            b"user\0alice\0database\0appdb\0application_name\0\xff\0client_encoding\0LATIN1\0\0",
        )
        .unwrap() else {
            panic!("startup packet was parsed as a cancel request");
        };

        assert_eq!(profile.application_name, Some(vec![0xff]));
        assert_eq!(profile.client_encoding.as_deref(), Some("LATIN1"));
        let packet = startup_packet("alice", "appdb", &profile).unwrap();
        assert!(
            packet
                .windows(b"application_name\0\xff\0".len())
                .any(|window| window == b"application_name\0\xff\0")
        );

        let status = frame(b'S', b"application_name\0\xff\0").unwrap();
        assert_eq!(
            parameter_status(&status),
            Some((&b"application_name"[..], &[0xff][..]))
        );
    }

    #[tokio::test]
    async fn frame_reader_keeps_a_split_header_and_large_body() {
        let message = frame(b'Q', &vec![b'x'; 128 * 1024]).unwrap();
        let (mut writer, reader) = duplex(32);
        let mut reader = FrameReader::new(reader);
        let sender = tokio::spawn(async move {
            writer.write_all(&message[..3]).await.unwrap();
            tokio::task::yield_now().await;
            writer.write_all(&message[3..]).await.unwrap();
        });

        let received = reader.read_frame().await.unwrap().unwrap();
        sender.await.unwrap();
        assert_eq!(received.len(), 1 + 4 + 128 * 1024);
        assert_eq!(frame_kind(&received), b'Q');
        assert_eq!(frame_body(&received).len(), 128 * 1024);
    }

    #[tokio::test]
    async fn bounded_frame_write_times_out_when_peer_stops_reading() {
        let (mut writer, _reader) = duplex(1);
        let error = write_frame_bounded(&mut writer, &[b'x'; 16], Duration::from_millis(10))
            .await
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
