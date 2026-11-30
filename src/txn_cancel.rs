use std::io;
use std::io::Read as _;
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::protocol::frame;
use crate::transaction::BoxStream;
use crate::txn_config::Route;
use crate::txn_startup::{BackendEndpoint, BackendKeyData};

const CANCEL_REQUEST: u32 = 80_877_102;
const CANCEL_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const CANCEL_RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// The random process ID and secret key sent to one frontend client.
///
/// PostgreSQL does not require the process ID to identify the proxy process.
/// Both values are random so every client gets a separate credential.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct CancelKey {
    pub process_id: u32,
    pub secret_key: u32,
}

impl CancelKey {
    pub fn random() -> io::Result<Self> {
        loop {
            let mut bytes = [0; 8];
            std::fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
            let key = Self {
                process_id: u32::from_ne_bytes(bytes[..4].try_into().expect("four bytes"))
                    & 0x7fff_ffff,
                secret_key: u32::from_ne_bytes(bytes[4..].try_into().expect("four bytes")),
            };
            if key.process_id != 0 && key.secret_key != 0 {
                return Ok(key);
            }
        }
    }

    /// Builds the BackendKeyData frame that PostgreSQL clients store for later
    /// CancelRequest startup packets.
    pub fn backend_key_data(self) -> io::Result<Bytes> {
        let mut body = Vec::with_capacity(8);
        body.extend_from_slice(&self.process_id.to_be_bytes());
        body.extend_from_slice(&self.secret_key.to_be_bytes());
        frame(b'K', &body)
    }
}

/// The backend and its real PostgreSQL cancellation credential for one active
/// frontend request.
pub struct CancelTarget {
    pub endpoint: BackendEndpoint,
    pub backend_key: BackendKeyData,
    pub route: Route,
}

impl CancelTarget {
    pub fn new(endpoint: BackendEndpoint, backend_key: BackendKeyData, route: Route) -> Self {
        Self {
            endpoint,
            backend_key,
            route,
        }
    }

    fn backend_identity(&self) -> (BackendEndpoint, BackendKeyData) {
        (self.endpoint.clone(), self.backend_key)
    }
}

#[derive(Default)]
struct BindingState {
    target: Option<CancelTarget>,
    backend_identity: Option<(BackendEndpoint, BackendKeyData)>,
    request_open: bool,
    request_active: bool,
    pending_cancel: bool,
    poisoned: bool,
}

/// Serializes CancelRequest delivery with request completion and backend pool
/// release. A caller holds the state lock until PostgreSQL closes its cancel
/// socket, which confirms that the request reached the backend process.
pub struct CancelBinding {
    state: Mutex<BindingState>,
}

impl CancelBinding {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BindingState::default()),
        }
    }

    /// Marks frontend work that may need a backend cancellation. An idle
    /// CancelRequest never creates pending state.
    pub async fn begin_request(&self) {
        let mut state = self.state.lock().await;
        if !state.request_open {
            state.request_open = true;
            state.request_active = false;
            state.pending_cancel = false;
        }
    }

    pub async fn bind_target(&self, target: CancelTarget) {
        let mut state = self.state.lock().await;
        let identity = target.backend_identity();
        if state.backend_identity.as_ref() != Some(&identity) {
            state.poisoned = false;
            state.backend_identity = Some(identity);
        }
        state.target = Some(target);
    }

    /// Marks a queued request active after all its frontend bytes reach the
    /// selected backend. A cancel queued during backend checkout is sent now.
    pub async fn activate_request(&self) -> io::Result<bool> {
        let mut state = self.state.lock().await;
        if !state.request_open || state.target.is_none() {
            return Ok(false);
        }
        state.request_active = true;
        if !state.pending_cancel {
            return Ok(false);
        }
        state.pending_cancel = false;
        let target = target_snapshot(&state);
        send_locked(&mut state, &target).await
    }

    /// Clears request state when PostgreSQL reaches ReadyForQuery.
    pub async fn clear_request(&self) {
        let mut state = self.state.lock().await;
        state.target = None;
        state.request_open = false;
        state.request_active = false;
        state.pending_cancel = false;
    }

    /// Clears the backend assignment and reports whether a cancel may have
    /// reached PostgreSQL without an acknowledgement.
    pub async fn unassign(&self) -> bool {
        let mut state = self.state.lock().await;
        state.target = None;
        state.backend_identity = None;
        state.request_open = false;
        state.request_active = false;
        state.pending_cancel = false;
        std::mem::take(&mut state.poisoned)
    }

    /// Sends a cancel only while this frontend has an active backend request.
    /// The lock stays held through the backend's close of the cancel socket.
    pub async fn dispatch(&self) -> io::Result<bool> {
        let mut state = self.state.lock().await;
        if !state.request_open {
            return Ok(false);
        }
        if !state.request_active || state.target.is_none() {
            state.pending_cancel = true;
            return Ok(true);
        }
        let target = target_snapshot(&state);
        send_locked(&mut state, &target).await
    }
}

fn target_snapshot(state: &BindingState) -> CancelTarget {
    let target = state.target.as_ref().expect("active request has a target");
    CancelTarget::new(
        target.endpoint.clone(),
        target.backend_key,
        target.route.clone(),
    )
}

async fn send_locked(state: &mut BindingState, target: &CancelTarget) -> io::Result<bool> {
    // If this future is cancelled while the network operation is active, the
    // backend must not return to the pool with an uncertain request.
    let was_poisoned = state.poisoned;
    state.poisoned = true;
    match send_cancel(target).await {
        Ok(()) => {
            state.poisoned = was_poisoned;
            Ok(true)
        }
        Err(failure) => {
            state.poisoned = was_poisoned || failure.may_have_reached_backend;
            Err(failure.error)
        }
    }
}

impl Default for CancelBinding {
    fn default() -> Self {
        Self::new()
    }
}

struct CancelFailure {
    error: io::Error,
    may_have_reached_backend: bool,
}

async fn send_cancel(target: &CancelTarget) -> Result<(), CancelFailure> {
    let connect = async {
        match &target.endpoint {
            BackendEndpoint::Tcp {
                address,
                tls_server_name,
            } => crate::txn_tls::connect_tcp(*address, tls_server_name, &target.route)
                .await
                .map(|(stream, _, _)| stream),
            BackendEndpoint::Unix { path } => UnixStream::connect(path)
                .await
                .map(|stream| Box::new(stream) as BoxStream),
        }
    };
    let mut stream = timeout(CANCEL_CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| CancelFailure {
            error: io::Error::new(
                io::ErrorKind::TimedOut,
                "timed out opening PostgreSQL cancel connection",
            ),
            may_have_reached_backend: false,
        })?
        .map_err(|error| CancelFailure {
            error,
            may_have_reached_backend: false,
        })?;

    let packet = cancel_packet(target.backend_key.process_id, target.backend_key.secret_key);
    timeout(CANCEL_RESPONSE_TIMEOUT, async {
        stream.write_all(&packet).await?;
        stream.flush().await?;
        let mut response = [0; 1];
        match stream.read(&mut response).await? {
            0 => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "PostgreSQL returned data on a cancel connection",
            )),
        }
    })
    .await
    .map_err(|_| CancelFailure {
        error: io::Error::new(
            io::ErrorKind::TimedOut,
            "timed out waiting for PostgreSQL to process cancel request",
        ),
        may_have_reached_backend: true,
    })?
    .map_err(|error| CancelFailure {
        error,
        may_have_reached_backend: true,
    })
}

fn cancel_packet(process_id: u32, secret_key: u32) -> [u8; 16] {
    let mut packet = [0; 16];
    packet[..4].copy_from_slice(&16_u32.to_be_bytes());
    packet[4..8].copy_from_slice(&CANCEL_REQUEST.to_be_bytes());
    packet[8..12].copy_from_slice(&process_id.to_be_bytes());
    packet[12..].copy_from_slice(&secret_key.to_be_bytes());
    packet
}

#[cfg(test)]
mod tests {
    use super::{CancelBinding, CancelKey, cancel_packet};

    #[test]
    fn cancel_packet_uses_postgres_startup_framing() {
        let packet = cancel_packet(0x1234_5678, 0x9abc_def0);

        assert_eq!(packet.len(), 16);
        assert_eq!(&packet[0..4], &16_u32.to_be_bytes());
        assert_eq!(&packet[4..8], &80_877_102_u32.to_be_bytes());
        assert_eq!(&packet[8..12], &0x1234_5678_u32.to_be_bytes());
        assert_eq!(&packet[12..16], &0x9abc_def0_u32.to_be_bytes());
    }

    #[test]
    fn every_frontend_cancel_key_has_nonzero_random_material() {
        let first = CancelKey::random().unwrap();
        let second = CancelKey::random().unwrap();

        assert!(first != second);
        assert_eq!(first.process_id & 0x8000_0000, 0);
        assert_eq!(second.process_id & 0x8000_0000, 0);
        assert_ne!(first.secret_key, 0);
        assert_ne!(second.secret_key, 0);
    }

    #[tokio::test]
    async fn idle_cancel_is_not_retained_for_a_later_request() {
        let binding = CancelBinding::new();

        assert!(!binding.dispatch().await.unwrap());
        binding.begin_request().await;
        let state = binding.state.lock().await;
        assert!(state.request_open);
        assert!(!state.pending_cancel);
    }

    #[tokio::test]
    async fn cancel_waiting_for_a_backend_is_scoped_to_open_request() {
        let binding = CancelBinding::new();

        binding.begin_request().await;
        assert!(binding.dispatch().await.unwrap());
        assert!(binding.state.lock().await.pending_cancel);
        binding.clear_request().await;
        binding.begin_request().await;

        let state = binding.state.lock().await;
        assert!(state.request_open);
        assert!(!state.pending_cancel);
    }
}
