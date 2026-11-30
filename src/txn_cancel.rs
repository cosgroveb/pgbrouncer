use std::io;
use std::io::Read as _;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::{Mutex, Notify};
use tokio::time::{Instant as TokioInstant, timeout_at};

use crate::protocol::frame;
use crate::transaction::BoxStream;
use crate::txn_capacity::CancelCapacity;
use crate::txn_config::{Level, Route, duration_option, log};
use crate::txn_startup::{BackendEndpoint, BackendKeyData};

const CANCEL_REQUEST: u32 = 80_877_102;
const DEFAULT_SERVER_CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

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
#[derive(Clone)]
pub struct CancelTarget {
    pub endpoint: BackendEndpoint,
    pub backend_key: BackendKeyData,
    pub route: Route,
    pub capacity: Arc<CancelCapacity>,
    pub server_connect_timeout: Duration,
}

impl CancelTarget {
    pub fn new(
        endpoint: BackendEndpoint,
        backend_key: BackendKeyData,
        route: Route,
        capacity: Arc<CancelCapacity>,
    ) -> io::Result<Self> {
        let server_connect_timeout = duration_option(
            &route.options,
            "server_connect_timeout",
            DEFAULT_SERVER_CONNECT_TIMEOUT,
        )?;
        Ok(Self {
            endpoint,
            backend_key,
            route,
            capacity,
            server_connect_timeout,
        })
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
    cancel_sent: bool,
    cancel_in_flight: bool,
    pending_cancel: bool,
    request_generation: u64,
    assignment_generation: u64,
    backend_generation: u64,
    poisoned: bool,
}

/// Tracks CancelRequest delivery with request completion and backend pool
/// release. Network I/O runs without the state lock.
pub struct CancelBinding {
    state: Mutex<BindingState>,
    changed: Notify,
}

impl CancelBinding {
    pub fn new() -> Self {
        Self {
            state: Mutex::new(BindingState::default()),
            changed: Notify::new(),
        }
    }

    /// Marks frontend work that may need a backend cancellation. An idle
    /// CancelRequest never creates pending state.
    pub async fn begin_request(&self) -> bool {
        let mut state = self.state.lock().await;
        if state.poisoned || state.cancel_in_flight {
            return false;
        }
        if !state.request_open {
            state.request_open = true;
            state.request_active = false;
            state.cancel_sent = false;
            state.pending_cancel = false;
            state.request_generation = state.request_generation.wrapping_add(1);
        }
        true
    }

    pub async fn bind_target(&self, target: CancelTarget) {
        let mut state = self.state.lock().await;
        let identity = target.backend_identity();
        let assignment_changed = state.backend_identity.as_ref() != Some(&identity)
            || state
                .target
                .as_ref()
                .is_none_or(|current| !current.capacity.is_same_pool(&target.capacity));
        if state.backend_identity.as_ref() != Some(&identity) {
            state.poisoned = state.cancel_in_flight;
            state.backend_identity = Some(identity);
            state.backend_generation = state.backend_generation.wrapping_add(1);
        }
        state.target = Some(target);
        if assignment_changed {
            state.assignment_generation = state.assignment_generation.wrapping_add(1);
            drop(state);
            self.changed.notify_waiters();
        }
    }

    /// Marks a queued request active after all its frontend bytes reach the
    /// selected backend. A queued cancel is dispatched in the background so
    /// a full cancel queue cannot stop the session from reading the query.
    pub async fn activate_request(self: &Arc<Self>, wait_timeout: Duration) -> io::Result<bool> {
        let generation = {
            let mut state = self.state.lock().await;
            if !state.request_open || state.target.is_none() {
                return Ok(false);
            }
            state.request_active = true;
            if !state.pending_cancel || state.cancel_sent {
                return Ok(false);
            }
            state.pending_cancel = false;
            state.cancel_sent = true;
            state.request_generation
        };

        let binding = Arc::clone(self);
        tokio::spawn(async move {
            if let Err(error) = binding.dispatch_claimed(generation, wait_timeout).await {
                log(
                    Level::Log,
                    format!("could not dispatch queued PostgreSQL cancel: {error}"),
                );
            }
        });
        Ok(true)
    }

    /// Clears request state when PostgreSQL reaches ReadyForQuery.
    pub async fn clear_request(&self) {
        let mut state = self.state.lock().await;
        state.target = None;
        state.request_open = false;
        state.request_active = false;
        state.cancel_sent = false;
        state.pending_cancel = false;
        state.request_generation = state.request_generation.wrapping_add(1);
        state.assignment_generation = state.assignment_generation.wrapping_add(1);
        drop(state);
        self.changed.notify_waiters();
    }

    /// Clears the backend assignment and reports whether a cancel may have
    /// reached PostgreSQL without an acknowledgement.
    pub async fn unassign(&self) -> bool {
        let mut state = self.state.lock().await;
        state.target = None;
        state.backend_identity = None;
        state.request_open = false;
        state.request_active = false;
        state.cancel_sent = false;
        state.cancel_in_flight = false;
        state.pending_cancel = false;
        state.request_generation = state.request_generation.wrapping_add(1);
        state.assignment_generation = state.assignment_generation.wrapping_add(1);
        state.backend_generation = state.backend_generation.wrapping_add(1);
        let poisoned = std::mem::take(&mut state.poisoned);
        drop(state);
        self.changed.notify_waiters();
        poisoned
    }

    /// Sends a cancel only while this frontend has an active backend request.
    /// A request that still waits for a backend keeps a generation-scoped
    /// cancellation flag and closes the original CancelRequest socket promptly.
    /// The timeout bounds capacity and network waits for an assigned target.
    pub async fn dispatch(self: &Arc<Self>, wait_timeout: Duration) -> io::Result<bool> {
        let request_generation = {
            let mut state = self.state.lock().await;
            if !state.request_open {
                return Ok(false);
            }
            if !state.request_active || state.target.is_none() {
                state.pending_cancel = true;
                return Ok(false);
            }
            if state.cancel_sent {
                return Ok(false);
            }
            state.cancel_sent = true;
            state.request_generation
        };

        self.dispatch_claimed(request_generation, wait_timeout)
            .await
    }

    pub async fn cancel_in_flight(&self) -> bool {
        self.state.lock().await.cancel_in_flight
    }

    pub async fn wait_for_cancel_complete(&self) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if !self.cancel_in_flight().await {
                return;
            }
            notified.await;
        }
    }

    async fn wait_for_backend_unassign(&self, backend_generation: u64) {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let state = self.state.lock().await;
            let unassigned =
                state.backend_generation != backend_generation || state.backend_identity.is_none();
            drop(state);
            if unassigned {
                return;
            }
            notified.await;
        }
    }

    async fn dispatch_claimed(
        self: &Arc<Self>,
        request_generation: u64,
        wait_timeout: Duration,
    ) -> io::Result<bool> {
        let deadline = (!wait_timeout.is_zero())
            .then(|| Instant::now().checked_add(wait_timeout))
            .flatten();
        loop {
            let (assignment_generation, target) = {
                let state = self.state.lock().await;
                if !state.request_open || state.request_generation != request_generation {
                    return Ok(false);
                }
                let Some(target) = state.target.as_ref() else {
                    return Ok(false);
                };
                if !state.request_active {
                    return Ok(false);
                }
                (state.assignment_generation, target.clone())
            };

            let acquire = target.capacity.acquire_until(deadline);
            tokio::pin!(acquire);
            let _permit = tokio::select! {
                biased;
                changed = self.wait_until_assignment_or_request_changes(
                    request_generation,
                    assignment_generation,
                ) => match changed {
                    BindingChange::Request => return Ok(false),
                    BindingChange::Assignment => continue,
                },
                permit = &mut acquire => match permit {
                    Some(permit) => permit,
                    None if deadline.is_some_and(|deadline| Instant::now() >= deadline) => {
                        self.release_cancel_claim(request_generation).await;
                        return Err(cancel_wait_error().error);
                    }
                    None => {
                        self.release_cancel_claim(request_generation).await;
                        return Ok(false);
                    },
                },
            };
            let (previous_poisoned, backend_generation) = {
                let mut state = self.state.lock().await;
                if !state.request_open || state.request_generation != request_generation {
                    return Ok(false);
                }
                if state.assignment_generation != assignment_generation {
                    continue;
                }
                if !state.request_active || state.target.is_none() {
                    state.cancel_sent = false;
                    state.pending_cancel = true;
                    return Ok(false);
                }
                let current = state.target.as_ref().expect("active request has a target");
                if !current.capacity.is_same_pool(&target.capacity)
                    || current.backend_identity() != target.backend_identity()
                {
                    continue;
                }
                let previous_poisoned = state.poisoned;
                state.poisoned = true;
                state.cancel_in_flight = true;
                (previous_poisoned, state.backend_generation)
            };
            self.changed.notify_waiters();

            let result = tokio::select! {
                result = send_cancel(&target, deadline) => result,
                _ = self.wait_for_backend_unassign(backend_generation) => return Ok(false),
            };
            let mut state = self.state.lock().await;
            if state.cancel_in_flight
                && state.backend_identity.as_ref() == Some(&target.backend_identity())
            {
                state.cancel_in_flight = false;
                match &result {
                    Ok(()) => state.poisoned = previous_poisoned,
                    Err(failure) => {
                        state.poisoned = previous_poisoned || failure.may_have_reached_backend;
                        if !failure.may_have_reached_backend
                            && state.request_open
                            && state.request_generation == request_generation
                        {
                            state.cancel_sent = false;
                        }
                    }
                }
                drop(state);
                self.changed.notify_waiters();
            }
            return result.map(|()| true).map_err(|failure| failure.error);
        }
    }

    async fn release_cancel_claim(&self, generation: u64) {
        let mut state = self.state.lock().await;
        if state.request_open && state.request_generation == generation {
            state.cancel_sent = false;
        }
    }

    async fn wait_until_assignment_or_request_changes(
        &self,
        request_generation: u64,
        assignment_generation: u64,
    ) -> BindingChange {
        loop {
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let state = self.state.lock().await;
            let change = if !state.request_open || state.request_generation != request_generation {
                Some(BindingChange::Request)
            } else if state.assignment_generation != assignment_generation {
                Some(BindingChange::Assignment)
            } else {
                None
            };
            drop(state);
            if let Some(change) = change {
                return change;
            }
            notified.await;
        }
    }
}

enum BindingChange {
    Request,
    Assignment,
}

fn cancel_wait_error() -> CancelFailure {
    CancelFailure {
        error: io::Error::new(io::ErrorKind::TimedOut, "cancel_wait_timeout"),
        may_have_reached_backend: false,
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

async fn send_cancel(
    target: &CancelTarget,
    cancel_deadline: Option<Instant>,
) -> Result<(), CancelFailure> {
    let connect = async {
        match &target.endpoint {
            BackendEndpoint::Tcp {
                address,
                tls_server_name,
            } => {
                let mut connected = false;
                crate::txn_tls::connect_tcp(
                    *address,
                    tls_server_name,
                    &target.route,
                    &mut connected,
                )
                .await
                .map(|(stream, _, _)| stream)
            }
            BackendEndpoint::Unix { path } => UnixStream::connect(path)
                .await
                .map(|stream| Box::new(stream) as BoxStream),
        }
    };
    let server_connect_deadline = (!target.server_connect_timeout.is_zero())
        .then(|| Instant::now().checked_add(target.server_connect_timeout))
        .flatten();
    let connect_deadline = earliest_deadline(server_connect_deadline, cancel_deadline);
    let cancel_deadline_wins = cancel_deadline.is_some_and(|cancel_deadline| {
        server_connect_deadline.is_none_or(|server_deadline| cancel_deadline <= server_deadline)
    });
    let connection = match connect_deadline {
        Some(deadline) => match timeout_at(TokioInstant::from_std(deadline), connect).await {
            Ok(result) => result,
            Err(_) if cancel_deadline_wins => return Err(cancel_wait_error()),
            Err(_) => {
                return Err(CancelFailure {
                    error: io::Error::new(io::ErrorKind::TimedOut, "connect timeout"),
                    may_have_reached_backend: false,
                });
            }
        },
        None => connect.await,
    };
    let mut stream = connection.map_err(|error| CancelFailure {
        error,
        may_have_reached_backend: false,
    })?;

    let packet = cancel_packet(target.backend_key.process_id, target.backend_key.secret_key);
    let send = async {
        stream.write_all(&packet).await?;
        stream.flush().await?;
        Ok::<(), io::Error>(())
    };
    match cancel_deadline {
        Some(deadline) => match timeout_at(TokioInstant::from_std(deadline), send).await {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                return Err(CancelFailure {
                    error,
                    may_have_reached_backend: true,
                });
            }
            Err(_) => {
                return Err(CancelFailure {
                    error: cancel_wait_error().error,
                    may_have_reached_backend: true,
                });
            }
        },
        None => {
            send.await.map_err(|error| CancelFailure {
                error,
                may_have_reached_backend: true,
            })?;
        }
    }
    let mut response = [0; 1];
    match stream.read(&mut response).await {
        Ok(0) => Ok(()),
        Ok(_) => Err(CancelFailure {
            error: io::Error::new(
                io::ErrorKind::InvalidData,
                "PostgreSQL returned data on a cancel connection",
            ),
            may_have_reached_backend: true,
        }),
        Err(error) => Err(CancelFailure {
            error,
            may_have_reached_backend: true,
        }),
    }
}

fn earliest_deadline(first: Option<Instant>, second: Option<Instant>) -> Option<Instant> {
    match (first, second) {
        (Some(first), Some(second)) => Some(first.min(second)),
        (first, second) => first.or(second),
    }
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
    use std::sync::Arc;
    use std::time::Duration;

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
        let binding = Arc::new(CancelBinding::new());

        assert!(!binding.dispatch(Duration::ZERO).await.unwrap());
        binding.begin_request().await;
        let state = binding.state.lock().await;
        assert!(state.request_open);
        assert!(!state.pending_cancel);
    }

    #[tokio::test]
    async fn cancel_waiting_for_a_backend_acknowledges_without_waiting_for_assignment() {
        let binding = Arc::new(CancelBinding::new());

        binding.begin_request().await;
        assert!(!binding.dispatch(Duration::ZERO).await.unwrap());
        assert!(binding.state.lock().await.pending_cancel);
        binding.clear_request().await;
        binding.begin_request().await;

        let state = binding.state.lock().await;
        assert!(state.request_open);
        assert!(!state.pending_cancel);
    }

    #[tokio::test]
    async fn cancel_completion_wakes_waiting_frontend_work() {
        let binding = Arc::new(CancelBinding::new());
        assert!(binding.begin_request().await);
        {
            let mut state = binding.state.lock().await;
            state.cancel_in_flight = true;
        }

        let waiter = {
            let binding = Arc::clone(&binding);
            tokio::spawn(async move { binding.wait_for_cancel_complete().await })
        };
        tokio::task::yield_now().await;
        binding.state.lock().await.cancel_in_flight = false;
        binding.changed.notify_waiters();
        waiter.await.unwrap();
        assert!(binding.begin_request().await);
    }
}
