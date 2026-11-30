//! Shared accounting for backend and cancellation connection slots.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::sync::Notify;

#[derive(Clone)]
pub(crate) struct BackendCapacity {
    inner: Arc<BackendCapacityInner>,
}

struct BackendCapacityInner {
    admission: Mutex<()>,
    state: Mutex<BackendCapacityState>,
    changed: Notify,
    version: AtomicU64,
    next_pool_id: AtomicU64,
}

#[derive(Default)]
struct BackendCapacityState {
    pools: HashMap<u64, PoolCounts>,
    databases: HashMap<String, usize>,
    users: HashMap<String, usize>,
}

struct PoolCounts {
    database: String,
    user: String,
    pool_size: usize,
    reserve_pool_size: usize,
    max_database: usize,
    max_user: usize,
    allocated: usize,
    cancel_active: usize,
    cancel_queue: VecDeque<u64>,
    next_cancel_ticket: u64,
    established: usize,
    connecting: usize,
    closed: bool,
}

pub(crate) struct PoolCapacity {
    backend: BackendCapacity,
    id: u64,
}

pub(crate) struct CapacityAdmission<'a> {
    backend: &'a BackendCapacityInner,
    _guard: std::sync::MutexGuard<'a, ()>,
}

pub(crate) struct PoolSlot {
    backend: BackendCapacity,
    id: u64,
    reserve_pool: bool,
    established: bool,
    connecting: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CapacityPressure {
    pub local_pool_full: bool,
    pub database_full: bool,
    pub user_full: bool,
}

impl Default for BackendCapacity {
    fn default() -> Self {
        Self {
            inner: Arc::new(BackendCapacityInner {
                admission: Mutex::new(()),
                state: Mutex::new(BackendCapacityState::default()),
                changed: Notify::new(),
                version: AtomicU64::new(0),
                next_pool_id: AtomicU64::new(1),
            }),
        }
    }
}

impl BackendCapacity {
    fn admission(&self) -> CapacityAdmission<'_> {
        CapacityAdmission {
            backend: self.inner.as_ref(),
            _guard: self
                .inner
                .admission
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        }
    }

    pub(crate) fn register_pool(
        &self,
        database: &str,
        user: &str,
        pool_size: usize,
        reserve_pool_size: usize,
    ) -> PoolCapacity {
        let id = self.inner.next_pool_id.fetch_add(1, Ordering::Relaxed);
        self.state().pools.insert(
            id,
            PoolCounts {
                database: database.to_owned(),
                user: user.to_owned(),
                pool_size,
                reserve_pool_size,
                max_database: 0,
                max_user: 0,
                allocated: 0,
                cancel_active: 0,
                cancel_queue: VecDeque::new(),
                next_cancel_ticket: 0,
                established: 0,
                connecting: 0,
                closed: false,
            },
        );
        PoolCapacity {
            backend: self.clone(),
            id,
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, BackendCapacityState> {
        self.inner
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn changed(&self) {
        self.inner.version.fetch_add(1, Ordering::Release);
        self.inner.changed.notify_waiters();
    }

    fn version(&self) -> u64 {
        self.inner.version.load(Ordering::Acquire)
    }

    pub(crate) fn database_connections(&self, database: &str) -> usize {
        self.state()
            .databases
            .get(database)
            .copied()
            .unwrap_or_default()
    }

    pub(crate) fn user_connections(&self, user: &str) -> usize {
        self.state().users.get(user).copied().unwrap_or_default()
    }

    async fn changed_since(&self, version: u64) {
        loop {
            let notified = self.inner.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.version() != version {
                return;
            }
            notified.await;
            if self.version() != version {
                return;
            }
        }
    }

    fn remove_pool_if_closed_and_empty(state: &mut BackendCapacityState, id: u64) {
        if state.pools.get(&id).is_some_and(|pool| {
            pool.closed
                && pool.allocated == 0
                && pool.cancel_active == 0
                && pool.cancel_queue.is_empty()
        }) {
            state.pools.remove(&id);
        }
    }
}

impl PoolCapacity {
    pub(crate) fn id(&self) -> u64 {
        self.id
    }

    pub(crate) fn try_acquire(
        &self,
        reserve_pool_allowed: bool,
        max_database: usize,
        max_user: usize,
    ) -> io::Result<Option<PoolSlot>> {
        let admission = self.backend.admission();
        self.try_acquire_locked(&admission, reserve_pool_allowed, max_database, max_user)
    }

    pub(crate) fn admission(&self) -> CapacityAdmission<'_> {
        self.backend.admission()
    }

    pub(crate) fn try_acquire_locked(
        &self,
        admission: &CapacityAdmission<'_>,
        reserve_pool_allowed: bool,
        max_database: usize,
        max_user: usize,
    ) -> io::Result<Option<PoolSlot>> {
        debug_assert!(std::ptr::eq(admission.backend, self.backend.inner.as_ref()));
        let mut state = self.backend.state();
        let pool = state.pools.get(&self.id).ok_or_else(pool_closed_error)?;
        if pool.closed {
            return Err(pool_closed_error());
        }

        let pool_limit = if pool.pool_size == 0 {
            None
        } else {
            Some(pool.pool_size.saturating_add(if reserve_pool_allowed {
                pool.reserve_pool_size
            } else {
                0
            }))
        };
        if pool_limit
            .is_some_and(|limit| pool.allocated.saturating_add(pool.cancel_active) >= limit)
        {
            return Ok(None);
        }
        if max_database != 0
            && state
                .databases
                .get(&pool.database)
                .copied()
                .unwrap_or_default()
                >= max_database
        {
            return Ok(None);
        }
        if max_user != 0 && state.users.get(&pool.user).copied().unwrap_or_default() >= max_user {
            return Ok(None);
        }

        let reserve_pool = pool.pool_size != 0
            && pool.allocated.saturating_add(pool.cancel_active) >= pool.pool_size;
        let database = pool.database.clone();
        let user = pool.user.clone();
        state
            .pools
            .get_mut(&self.id)
            .expect("pool was checked")
            .allocated += 1;
        *state.databases.entry(database).or_default() += 1;
        *state.users.entry(user).or_default() += 1;
        Ok(Some(PoolSlot {
            backend: self.backend.clone(),
            id: self.id,
            reserve_pool,
            established: false,
            connecting: false,
        }))
    }

    pub(crate) fn pressure(
        &self,
        reserve_pool_allowed: bool,
        max_database: usize,
        max_user: usize,
    ) -> CapacityPressure {
        let state = self.backend.state();
        let Some(pool) = state.pools.get(&self.id) else {
            return CapacityPressure {
                local_pool_full: true,
                ..CapacityPressure::default()
            };
        };
        let pool_limit = if pool.pool_size == 0 {
            None
        } else {
            Some(pool.pool_size.saturating_add(if reserve_pool_allowed {
                pool.reserve_pool_size
            } else {
                0
            }))
        };
        CapacityPressure {
            local_pool_full: pool.closed
                || pool_limit.is_some_and(|limit| {
                    pool.allocated.saturating_add(pool.cancel_active) >= limit
                }),
            database_full: max_database != 0
                && state
                    .databases
                    .get(&pool.database)
                    .copied()
                    .unwrap_or_default()
                    >= max_database,
            user_full: max_user != 0
                && state.users.get(&pool.user).copied().unwrap_or_default() >= max_user,
        }
    }

    pub(crate) fn resize(&self, pool_size: usize, reserve_pool_size: usize) -> bool {
        let changed = {
            let _admission = self.backend.admission();
            let mut state = self.backend.state();
            let Some(pool) = state.pools.get_mut(&self.id) else {
                return false;
            };
            if pool.pool_size == pool_size && pool.reserve_pool_size == reserve_pool_size {
                false
            } else {
                pool.pool_size = pool_size;
                pool.reserve_pool_size = reserve_pool_size;
                true
            }
        };
        if changed {
            self.backend.changed();
        }
        changed
    }

    pub(crate) fn set_aggregate_limits(&self, max_database: usize, max_user: usize) -> bool {
        let _admission = self.backend.admission();
        let mut state = self.backend.state();
        let Some(pool) = state.pools.get_mut(&self.id) else {
            return false;
        };
        if pool.max_database == max_database && pool.max_user == max_user {
            return false;
        }
        pool.max_database = max_database;
        pool.max_user = max_user;
        true
    }

    pub(crate) fn close(&self) {
        {
            let mut state = self.backend.state();
            if let Some(pool) = state.pools.get_mut(&self.id) {
                pool.closed = true;
            }
            BackendCapacity::remove_pool_if_closed_and_empty(&mut state, self.id);
        }
        self.backend.changed();
    }

    pub(crate) fn over_limit(&self) -> bool {
        let state = self.backend.state();
        state.pools.get(&self.id).is_some_and(|pool| {
            pool.pool_size != 0
                && pool.allocated > pool.pool_size.saturating_add(pool.reserve_pool_size)
        })
    }

    pub(crate) fn can_checkout(&self) -> bool {
        let state = self.backend.state();
        state.pools.get(&self.id).is_some_and(|pool| {
            !pool.closed
                && (pool.pool_size == 0
                    || pool.allocated <= pool.pool_size.saturating_add(pool.reserve_pool_size))
        })
    }

    pub(crate) fn allocated(&self) -> usize {
        self.backend
            .state()
            .pools
            .get(&self.id)
            .map_or(0, |pool| pool.allocated)
    }

    pub(crate) fn notify_changed(&self) {
        self.backend.changed();
    }

    pub(crate) fn has_established(&self) -> bool {
        self.backend
            .state()
            .pools
            .get(&self.id)
            .is_some_and(|pool| pool.established != 0)
    }

    pub(crate) fn has_connecting(&self) -> bool {
        self.backend
            .state()
            .pools
            .get(&self.id)
            .is_some_and(|pool| pool.connecting != 0)
    }

    pub(crate) fn version(&self) -> u64 {
        self.backend.version()
    }

    pub(crate) async fn changed_since(&self, version: u64) {
        self.backend.changed_since(version).await;
    }

    pub(crate) fn cancel_capacity(&self) -> Arc<CancelCapacity> {
        Arc::new(CancelCapacity {
            backend: self.backend.clone(),
            id: self.id,
        })
    }
}

impl Drop for PoolCapacity {
    fn drop(&mut self) {
        self.close();
    }
}

impl PoolSlot {
    pub(crate) fn is_reserve_pool(&self) -> bool {
        self.reserve_pool
    }

    pub(crate) fn mark_connecting(&mut self) {
        if self.established || self.connecting {
            return;
        }
        if let Some(pool) = self.backend.state().pools.get_mut(&self.id) {
            pool.connecting += 1;
            self.connecting = true;
        }
    }

    pub(crate) fn mark_established(&mut self) {
        if self.established {
            return;
        }
        let mut state = self.backend.state();
        if let Some(pool) = state.pools.get_mut(&self.id) {
            if self.connecting {
                pool.connecting -= 1;
                self.connecting = false;
            }
            pool.established += 1;
            self.established = true;
        }
    }
}

impl Drop for PoolSlot {
    fn drop(&mut self) {
        {
            let mut guard = self.backend.state();
            let state = &mut *guard;
            let Some(pool) = state.pools.get_mut(&self.id) else {
                debug_assert!(false, "backend pool capacity record is missing");
                return;
            };
            pool.allocated -= 1;
            if self.established {
                pool.established -= 1;
            }
            if self.connecting {
                pool.connecting -= 1;
            }
            decrement(&mut state.databases, &pool.database);
            decrement(&mut state.users, &pool.user);
            BackendCapacity::remove_pool_if_closed_and_empty(state, self.id);
        }
        self.backend.changed();
    }
}

fn decrement(counts: &mut HashMap<String, usize>, key: &str) {
    let Some(count) = counts.get_mut(key) else {
        debug_assert!(false, "backend connection counter is missing");
        return;
    };
    *count -= 1;
    if *count == 0 {
        counts.remove(key);
    }
}

fn pool_closed_error() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "backend pool is closed")
}

pub(crate) struct CancelCapacity {
    backend: BackendCapacity,
    id: u64,
}

pub(crate) struct CancelPermit {
    backend: BackendCapacity,
    id: u64,
}

struct CancelWaiter {
    backend: BackendCapacity,
    id: u64,
    ticket: u64,
}

impl CancelCapacity {
    pub(crate) fn is_same_pool(&self, other: &Self) -> bool {
        self.id == other.id && Arc::ptr_eq(&self.backend.inner, &other.backend.inner)
    }

    pub(crate) async fn acquire_until(
        self: &Arc<Self>,
        deadline: Option<Instant>,
    ) -> Option<CancelPermit> {
        if let Some(permit) = self.try_acquire_now() {
            return Some(permit);
        }
        let waiter = self.enqueue()?;
        loop {
            let version = self.backend.version();
            if self.is_closed() {
                return None;
            }
            if let Some(permit) = self.try_acquire_queued(waiter.ticket) {
                return Some(permit);
            }
            if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                return None;
            }
            let changed = self.backend.changed_since(version);
            tokio::pin!(changed);
            match deadline {
                Some(deadline) => {
                    tokio::select! {
                        _ = &mut changed => {},
                        _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => return None,
                    }
                }
                None => changed.await,
            }
        }
    }

    fn try_acquire_now(self: &Arc<Self>) -> Option<CancelPermit> {
        let _admission = self.backend.admission();
        let mut state = self.backend.state();
        let pool = state.pools.get(&self.id)?;
        if (pool.closed && pool.allocated == 0) || !pool.cancel_queue.is_empty() {
            return None;
        }
        let limit = (pool.pool_size != 0).then(|| pool.pool_size.saturating_mul(2));
        if limit.is_some_and(|limit| pool.allocated.saturating_add(pool.cancel_active) >= limit) {
            return None;
        }

        let database = pool.database.clone();
        let user = pool.user.clone();
        if pool.pool_size == 0
            && ((pool.max_database != 0
                && state.databases.get(&database).copied().unwrap_or_default()
                    >= pool.max_database)
                || (pool.max_user != 0
                    && state.users.get(&user).copied().unwrap_or_default() >= pool.max_user))
        {
            return None;
        }
        state
            .pools
            .get_mut(&self.id)
            .expect("pool was checked")
            .cancel_active += 1;
        *state.databases.entry(database).or_default() += 1;
        *state.users.entry(user).or_default() += 1;
        Some(CancelPermit {
            backend: self.backend.clone(),
            id: self.id,
        })
    }

    fn enqueue(self: &Arc<Self>) -> Option<CancelWaiter> {
        let ticket = {
            let mut state = self.backend.state();
            let pool = state.pools.get_mut(&self.id)?;
            if pool.closed && pool.allocated == 0 {
                return None;
            }
            let ticket = pool.next_cancel_ticket;
            pool.next_cancel_ticket = pool.next_cancel_ticket.wrapping_add(1);
            pool.cancel_queue.push_back(ticket);
            ticket
        };
        self.backend.changed();
        Some(CancelWaiter {
            backend: self.backend.clone(),
            id: self.id,
            ticket,
        })
    }

    fn is_closed(&self) -> bool {
        self.backend
            .state()
            .pools
            .get(&self.id)
            .is_none_or(|pool| pool.closed && pool.allocated == 0)
    }

    fn try_acquire_queued(self: &Arc<Self>, ticket: u64) -> Option<CancelPermit> {
        let permit = {
            let _admission = self.backend.admission();
            let mut state = self.backend.state();
            let pool = state.pools.get(&self.id)?;
            if (pool.closed && pool.allocated == 0) || pool.cancel_queue.front() != Some(&ticket) {
                return None;
            }
            let limit = (pool.pool_size != 0).then(|| pool.pool_size.saturating_mul(2));
            if limit.is_some_and(|limit| pool.allocated.saturating_add(pool.cancel_active) >= limit)
            {
                return None;
            }
            let database = pool.database.clone();
            let user = pool.user.clone();
            if pool.pool_size == 0
                && ((pool.max_database != 0
                    && state.databases.get(&database).copied().unwrap_or_default()
                        >= pool.max_database)
                    || (pool.max_user != 0
                        && state.users.get(&user).copied().unwrap_or_default() >= pool.max_user))
            {
                return None;
            }
            let pool = state.pools.get_mut(&self.id).expect("pool was checked");
            pool.cancel_queue.pop_front();
            pool.cancel_active += 1;
            *state.databases.entry(database).or_default() += 1;
            *state.users.entry(user).or_default() += 1;
            CancelPermit {
                backend: self.backend.clone(),
                id: self.id,
            }
        };
        self.backend.changed();
        Some(permit)
    }
}

impl Drop for CancelWaiter {
    fn drop(&mut self) {
        {
            let mut state = self.backend.state();
            if let Some(pool) = state.pools.get_mut(&self.id) {
                pool.cancel_queue.retain(|ticket| *ticket != self.ticket);
            }
            BackendCapacity::remove_pool_if_closed_and_empty(&mut state, self.id);
        }
        self.backend.changed();
    }
}

impl Drop for CancelPermit {
    fn drop(&mut self) {
        {
            let mut state = self.backend.state();
            let Some(pool) = state.pools.get_mut(&self.id) else {
                debug_assert!(false, "backend pool capacity record is missing");
                return;
            };
            pool.cancel_active -= 1;
            let database = pool.database.clone();
            let user = pool.user.clone();
            decrement(&mut state.databases, &database);
            decrement(&mut state.users, &user);
            BackendCapacity::remove_pool_if_closed_and_empty(&mut state, self.id);
        }
        self.backend.changed();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn active_cancel_slot_holds_normal_pool_capacity_until_released() {
        let backend = BackendCapacity::default();
        let pool = backend.register_pool("db", "user", 1, 0);
        pool.set_aggregate_limits(1, 1);

        let normal_slot = pool.try_acquire(false, 1, 1).unwrap().unwrap();
        let cancel_capacity = pool.cancel_capacity();
        let cancel = cancel_capacity.acquire_until(None).await.unwrap();
        assert_eq!(backend.database_connections("db"), 2);
        assert_eq!(backend.user_connections("user"), 2);
        drop(normal_slot);

        assert!(pool.try_acquire(false, 1, 1).unwrap().is_none());
        drop(cancel);
        assert!(pool.try_acquire(false, 1, 1).unwrap().is_some());
    }

    #[tokio::test]
    async fn cancel_permit_with_unlimited_pool_waits_for_aggregate_limit() {
        let backend = BackendCapacity::default();
        let pool = backend.register_pool("db", "user", 0, 0);
        pool.set_aggregate_limits(1, 1);
        let normal_slot = pool.try_acquire(false, 1, 1).unwrap().unwrap();
        let cancel_capacity = pool.cancel_capacity();
        let acquiring = tokio::spawn(async move {
            cancel_capacity
                .acquire_until(Some(Instant::now() + std::time::Duration::from_secs(1)))
                .await
        });

        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        assert!(!acquiring.is_finished());
        drop(normal_slot);

        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(200), acquiring)
                .await
                .expect("cancel waiter should wake when the aggregate slot is released")
                .unwrap()
                .is_some()
        );
    }
}
