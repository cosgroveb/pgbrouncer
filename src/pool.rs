use std::io;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};
use tokio::time::{Instant, timeout, timeout_at};

use crate::config::Config;
use crate::protocol::{
    FrameReader, StartupProfile, command_tag, error_message, frame, frame_body, frame_kind,
    parameter_status, startup_packet,
};

const LOGIN_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const PING_TIMEOUT: Duration = Duration::from_secs(5);
const RESET_TIMEOUT: Duration = Duration::from_secs(5);

pub struct Backend {
    pub reader: FrameReader<OwnedReadHalf>,
    pub writer: OwnedWriteHalf,
    pub profile: StartupProfile,
    pub startup_messages: Vec<Bytes>,
}

impl Backend {
    pub async fn ping(&mut self) -> io::Result<()> {
        let query = frame(b'Q', b"SELECT 1\0")?;
        tokio::io::AsyncWriteExt::write_all(&mut self.writer, &query).await?;

        let mut command_seen = false;
        loop {
            let message =
                self.reader.read_frame().await?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "backend closed")
                })?;
            match frame_kind(&message) {
                b'T' | b'D' | b'N' | b'S' => {}
                b'C' if command_tag(&message) == Some("SELECT 1") => command_seen = true,
                b'Z' if frame_body(&message) == b"I" && command_seen => {
                    if self.reader.buffer_is_empty() {
                        return Ok(());
                    }
                    return Err(protocol_error("backend has buffered data after idle ping"));
                }
                b'E' => return Err(protocol_error("backend rejected idle ping")),
                b'Z' => return Err(protocol_error("backend ping did not finish idle")),
                _ => return Err(protocol_error("unexpected response to backend ping")),
            }
        }
    }

    pub async fn reset(&mut self) -> io::Result<()> {
        if !self.reader.buffer_is_empty() {
            return Err(protocol_error("backend has buffered data before reset"));
        }
        let reset = frame(b'Q', b"DISCARD ALL\0")?;
        tokio::io::AsyncWriteExt::write_all(&mut self.writer, &reset).await?;

        let mut command_seen = false;
        loop {
            let message =
                self.reader.read_frame().await?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "backend closed")
                })?;
            match frame_kind(&message) {
                b'S' => self.update_parameter_status(&message),
                b'N' => {}
                b'C' if command_tag(&message) == Some("DISCARD ALL") => command_seen = true,
                b'Z' if frame_body(&message) == b"I" && command_seen => {
                    if !self.reader.buffer_is_empty() {
                        return Err(protocol_error("backend has buffered data after reset"));
                    }
                    return Ok(());
                }
                b'E' => return Err(protocol_error("backend rejected DISCARD ALL")),
                b'Z' => return Err(protocol_error("backend reset did not finish idle")),
                _ => return Err(protocol_error("unexpected response to DISCARD ALL")),
            }
        }
    }

    fn update_parameter_status(&mut self, update: &Bytes) {
        let Some((name, _)) = parameter_status(update) else {
            return;
        };
        for message in &mut self.startup_messages {
            if parameter_status(message).is_some_and(|(old_name, _)| old_name == name) {
                *message = update.clone();
                return;
            }
        }
        let ready = self
            .startup_messages
            .iter()
            .position(|message| frame_kind(message) == b'Z')
            .unwrap_or(self.startup_messages.len());
        self.startup_messages.insert(ready, update.clone());
    }
}

pub struct BackendPool {
    config: Arc<Config>,
    idle: Mutex<Vec<Backend>>,
    slots: Arc<Semaphore>,
}

impl BackendPool {
    pub fn new(config: Arc<Config>) -> Self {
        Self {
            slots: Arc::new(Semaphore::new(config.pool_size)),
            config,
            idle: Mutex::new(Vec::new()),
        }
    }

    pub async fn checkout(
        &self,
        profile: &StartupProfile,
    ) -> Result<(Backend, OwnedSemaphorePermit), String> {
        let permit = timeout_at(
            Instant::now() + LOGIN_WAIT_TIMEOUT,
            self.slots.clone().acquire_owned(),
        )
        .await
        .map_err(|_| "timed out waiting for a backend session".to_owned())?
        .map_err(|_| "backend pool is closed".to_owned())?;

        let idle = {
            let mut idle = self.idle.lock().await;
            idle.iter()
                .position(|backend| &backend.profile == profile)
                .or_else(|| (!idle.is_empty()).then_some(0))
                .map(|index| idle.swap_remove(index))
        };

        if let Some(mut backend) = idle {
            if &backend.profile == profile
                && matches!(timeout(PING_TIMEOUT, backend.ping()).await, Ok(Ok(())))
            {
                return Ok((backend, permit));
            }
            drop(backend);
        }

        let backend = self.open_backend(profile.clone()).await?;
        Ok((backend, permit))
    }

    pub async fn checkin(&self, mut backend: Backend, permit: OwnedSemaphorePermit) {
        match timeout(RESET_TIMEOUT, backend.reset()).await {
            Ok(Ok(())) => {
                self.idle.lock().await.push(backend);
            }
            _ => drop(backend),
        }
        drop(permit);
    }

    async fn open_backend(&self, profile: StartupProfile) -> Result<Backend, String> {
        let stream = timeout(CONNECT_TIMEOUT, TcpStream::connect(self.config.backend))
            .await
            .map_err(|_| "timed out connecting to PostgreSQL".to_owned())?
            .map_err(|error| format!("could not connect to PostgreSQL: {error}"))?;
        stream
            .set_nodelay(true)
            .map_err(|error| format!("could not configure PostgreSQL connection: {error}"))?;
        let (reader, writer) = stream.into_split();
        let mut backend = Backend {
            reader: FrameReader::new(reader),
            writer,
            profile,
            startup_messages: Vec::new(),
        };

        let packet = startup_packet(&self.config.user, &self.config.database, &backend.profile)
            .map_err(|error| format!("could not build backend startup packet: {error}"))?;

        timeout(STARTUP_TIMEOUT, async {
            tokio::io::AsyncWriteExt::write_all(&mut backend.writer, &packet).await?;
            loop {
                let message = backend.reader.read_frame().await?.ok_or_else(|| {
                    io::Error::new(io::ErrorKind::UnexpectedEof, "backend closed")
                })?;
                match frame_kind(&message) {
                    b'R' => {
                        if frame_body(&message).len() != 4
                            || u32::from_be_bytes(frame_body(&message).try_into().unwrap()) != 0
                        {
                            return Err(protocol_error(
                                "PostgreSQL backend must accept trust authentication",
                            ));
                        }
                        backend.startup_messages.push(message);
                    }
                    b'K' => {}
                    b'S' | b'N' => backend.startup_messages.push(message),
                    b'Z' if frame_body(&message) == b"I" => {
                        backend.startup_messages.push(message);
                        return Ok(());
                    }
                    b'E' => {
                        let message = error_message(&message)
                            .unwrap_or("PostgreSQL rejected backend startup");
                        return Err(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            format!("PostgreSQL rejected backend startup: {message}"),
                        ));
                    }
                    _ => return Err(protocol_error("unexpected PostgreSQL startup response")),
                }
            }
        })
        .await
        .map_err(|_| "timed out waiting for PostgreSQL startup".to_owned())?
        .map_err(|error| format!("PostgreSQL startup failed: {error}"))?;

        Ok(backend)
    }
}

fn protocol_error(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
