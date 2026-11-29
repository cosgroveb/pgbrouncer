use std::sync::Arc;
use std::sync::Mutex;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::timeout;

use crate::config::Config;
use crate::pool::{Backend, BackendPool};
use crate::protocol::{
    FrameReader, StartupRequest, error_response, frame_body, frame_kind, read_startup, write_frame,
    write_frame_bounded,
};

const CLIENT_STARTUP_TIMEOUT: Duration = Duration::from_secs(5);
const FRAME_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn handle_client(mut stream: TcpStream, config: Arc<Config>, pool: Arc<BackendPool>) {
    let request = match timeout(CLIENT_STARTUP_TIMEOUT, read_startup(&mut stream)).await {
        Ok(Ok(request)) => request,
        Ok(Err(error)) => {
            send_startup_error(&mut stream, "08P01", &error.to_string()).await;
            return;
        }
        Err(_) => return,
    };

    let StartupRequest::Client {
        database,
        user,
        profile,
    } = request
    else {
        return;
    };

    if database != config.database {
        send_startup_error(&mut stream, "3D000", "database is not configured").await;
        return;
    }
    if user != config.user {
        send_startup_error(&mut stream, "28000", "user is not configured").await;
        return;
    }

    let (reader, mut writer) = stream.into_split();
    let mut client_reader = FrameReader::new(reader);
    let checkout = pool.checkout(&profile);
    tokio::pin!(checkout);
    let (mut backend, permit) = tokio::select! {
        result = &mut checkout => {
            match result {
                Ok(lease) => lease,
                Err(error) => {
                    eprintln!("pgbrouncer: backend checkout failed: {error}");
                    let _ = write_frame(&mut writer, &error_response("08006", &error)).await;
                    return;
                }
            }
        }
        message = client_reader.read_frame() => {
            match message {
                Ok(None) | Err(_) => return,
                Ok(Some(_)) => {
                    let _ = write_frame(
                        &mut writer,
                        &error_response("08P01", "client sent messages before login completed"),
                    )
                    .await;
                    return;
                }
            }
        }
    };

    for message in &backend.startup_messages {
        if write_frame_bounded(&mut writer, message, CLIENT_STARTUP_TIMEOUT)
            .await
            .is_err()
        {
            pool.checkin(backend, permit).await;
            return;
        }
    }

    if relay(&mut client_reader, &mut writer, &mut backend).await {
        pool.checkin(backend, permit).await;
    } else {
        drop(backend);
        drop(permit);
    }
}

async fn send_startup_error(stream: &mut TcpStream, code: &str, message: &str) {
    let _ = write_frame(stream, &error_response(code, message)).await;
}

async fn relay(
    client_reader: &mut FrameReader<OwnedReadHalf>,
    client_writer: &mut OwnedWriteHalf,
    backend: &mut Backend,
) -> bool {
    relay_messages(
        client_reader,
        client_writer,
        &mut backend.reader,
        &mut backend.writer,
    )
    .await
}

async fn relay_messages<CR, CW, BR, BW>(
    client_reader: &mut FrameReader<CR>,
    client_writer: &mut CW,
    backend_reader: &mut FrameReader<BR>,
    backend_writer: &mut BW,
) -> bool
where
    CR: tokio::io::AsyncRead + Unpin,
    CW: tokio::io::AsyncWrite + Unpin,
    BR: tokio::io::AsyncRead + Unpin,
    BW: tokio::io::AsyncWrite + Unpin,
{
    let state = Arc::new(Mutex::new(ProtocolState::default()));
    let result = {
        let client_to_backend = forward_client(client_reader, backend_writer, state.clone());
        let backend_to_client = forward_backend(backend_reader, client_writer, state.clone());
        tokio::pin!(client_to_backend);
        tokio::pin!(backend_to_client);

        tokio::select! {
            result = &mut client_to_backend => result,
            _ = &mut backend_to_client => DirectionEnd::BackendEnded,
        }
    };

    if result == DirectionEnd::ClientEnded {
        state
            .lock()
            .unwrap()
            .clean_boundary(client_reader, backend_reader)
    } else {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DirectionEnd {
    ClientEnded,
    BackendEnded,
    Failed,
}

struct ProtocolState {
    expected_ready: usize,
    ready_seen: usize,
    extended_open: bool,
    transaction_status: Option<u8>,
    copied: bool,
    uncertain: bool,
    client_write_in_progress: bool,
    backend_write_in_progress: bool,
}

impl Default for ProtocolState {
    fn default() -> Self {
        Self {
            expected_ready: 0,
            ready_seen: 0,
            extended_open: false,
            transaction_status: Some(b'I'),
            copied: false,
            uncertain: false,
            client_write_in_progress: false,
            backend_write_in_progress: false,
        }
    }
}

async fn forward_client<R, W>(
    client_reader: &mut FrameReader<R>,
    backend_writer: &mut W,
    state: Arc<Mutex<ProtocolState>>,
) -> DirectionEnd
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    loop {
        let message = match client_reader.read_frame().await {
            Ok(Some(message)) => message,
            Ok(None) => return DirectionEnd::ClientEnded,
            Err(_) => return DirectionEnd::Failed,
        };
        if frame_kind(&message) == b'X' {
            if !frame_body(&message).is_empty() {
                state.lock().unwrap().uncertain = true;
            }
            return DirectionEnd::ClientEnded;
        }

        {
            let mut state = state.lock().unwrap();
            state.client_write_in_progress = true;
            state.observe_frontend(&message);
        }
        if write_frame_bounded(backend_writer, &message, FRAME_WRITE_TIMEOUT)
            .await
            .is_err()
        {
            state.lock().unwrap().uncertain = true;
            return DirectionEnd::Failed;
        }
        state.lock().unwrap().client_write_in_progress = false;
    }
}

async fn forward_backend<R, W>(
    backend_reader: &mut FrameReader<R>,
    client_writer: &mut W,
    state: Arc<Mutex<ProtocolState>>,
) -> DirectionEnd
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    loop {
        let message = match backend_reader.read_frame().await {
            Ok(Some(message)) => message,
            Ok(None) | Err(_) => return DirectionEnd::BackendEnded,
        };
        {
            let mut state = state.lock().unwrap();
            if !state.observe_backend(&message) {
                continue;
            }
            state.backend_write_in_progress = true;
        }
        if write_frame_bounded(client_writer, &message, FRAME_WRITE_TIMEOUT)
            .await
            .is_err()
        {
            state.lock().unwrap().uncertain = true;
            return DirectionEnd::Failed;
        }
        state.lock().unwrap().backend_write_in_progress = false;
    }
}

impl ProtocolState {
    fn observe_frontend(&mut self, message: &[u8]) {
        match frame_kind(message) {
            b'Q' | b'F' => self.expect_ready(),
            b'S' => {
                self.expect_ready();
                self.extended_open = false;
            }
            b'P' | b'B' | b'D' | b'E' | b'C' | b'H' => self.extended_open = true,
            b'd' | b'c' | b'f' => self.copied = true,
            b'p' => self.uncertain = true,
            _ => self.uncertain = true,
        }
    }

    fn observe_backend(&mut self, message: &[u8]) -> bool {
        match frame_kind(message) {
            b'Z' => {
                let body = frame_body(message);
                if body.len() != 1
                    || !matches!(body[0], b'I' | b'T' | b'E')
                    || self.ready_seen >= self.expected_ready
                {
                    self.uncertain = true;
                } else {
                    self.ready_seen += 1;
                    self.transaction_status = Some(body[0]);
                }
            }
            b'G' | b'H' | b'W' | b'd' | b'c' | b'f' => self.copied = true,
            b'K' => {
                self.uncertain = true;
                return false;
            }
            b'R' => self.uncertain = true,
            b'A' => {}
            b'S' | b'T' | b'D' | b'C' | b'E' | b'N' | b'I' | b'1' | b'2' | b'3' | b'n' | b's'
            | b't' | b'V' | b'v' => {}
            _ => self.uncertain = true,
        }
        true
    }

    fn expect_ready(&mut self) {
        match self.expected_ready.checked_add(1) {
            Some(count) => self.expected_ready = count,
            None => self.uncertain = true,
        }
    }

    fn clean_boundary<CR, BR>(
        &self,
        client_reader: &FrameReader<CR>,
        backend_reader: &FrameReader<BR>,
    ) -> bool {
        self.ready_seen == self.expected_ready
            && !self.extended_open
            && self.transaction_status == Some(b'I')
            && !self.copied
            && !self.uncertain
            && !self.client_write_in_progress
            && !self.backend_write_in_progress
            && client_reader.buffer_is_empty()
            && backend_reader.buffer_is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{FrameReader, frame, frame_body, frame_kind};
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn relay_forwards_large_full_duplex_traffic_with_bounded_buffers() {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (client, front) = tokio::io::duplex(64);
            let (server, backend) = tokio::io::duplex(64);
            let (client_reader_half, mut client_writer_half) = tokio::io::split(client);
            let (front_reader_half, mut front_writer_half) = tokio::io::split(front);
            let (server_reader_half, mut server_writer_half) = tokio::io::split(server);
            let (backend_reader_half, mut backend_writer_half) = tokio::io::split(backend);

            let mut client_frames = FrameReader::new(client_reader_half);
            let mut front_frames = FrameReader::new(front_reader_half);
            let mut server_frames = FrameReader::new(server_reader_half);
            let mut backend_frames = FrameReader::new(backend_reader_half);

            let mut query = b"SELECT 1 /*".to_vec();
            query.extend(std::iter::repeat_n(b'x', 1024 * 1024));
            query.extend_from_slice(b"*/\0");
            let query_frame = frame(b'Q', &query).unwrap();

            let client_driver = async {
                client_writer_half.write_all(&query_frame).await.unwrap();
                let mut saw_notification = false;
                loop {
                    let message = client_frames.read_frame().await.unwrap().unwrap();
                    match frame_kind(&message) {
                        b'A' => {
                            saw_notification = frame_body(&message).len() >= 1024;
                        }
                        b'Z' => break,
                        _ => {}
                    }
                }
                assert!(saw_notification);
                let terminate = frame(b'X', &[]).unwrap();
                client_writer_half.write_all(&terminate).await.unwrap();
            };

            let server_driver = async {
                let mut notification = 42_u32.to_be_bytes().to_vec();
                notification.extend_from_slice(b"events\0");
                notification.extend(std::iter::repeat_n(b'x', 1024));
                notification.push(0);
                server_writer_half
                    .write_all(&frame(b'A', &notification).unwrap())
                    .await
                    .unwrap();

                let message = server_frames.read_frame().await.unwrap().unwrap();
                assert_eq!(frame_kind(&message), b'Q');
                assert_eq!(frame_body(&message), query);
                server_writer_half
                    .write_all(&frame(b'C', b"SELECT 1\0").unwrap())
                    .await
                    .unwrap();
                server_writer_half
                    .write_all(&frame(b'Z', b"I").unwrap())
                    .await
                    .unwrap();
            };

            let reusable = {
                let (reusable, (), ()) = tokio::join!(
                    relay_messages(
                        &mut front_frames,
                        &mut front_writer_half,
                        &mut backend_frames,
                        &mut backend_writer_half,
                    ),
                    client_driver,
                    server_driver,
                );
                reusable
            };
            assert!(reusable);
        })
        .await
        .expect("large full-duplex relay stalled");
    }
}
