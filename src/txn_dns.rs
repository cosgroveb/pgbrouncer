//! Retire connections to addresses that disappear from a hostname's DNS answer.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

#[derive(Default)]
pub struct DnsCache {
    hosts: Mutex<HashMap<String, Weak<Host>>>,
}

#[derive(Default)]
struct Host {
    addresses: Mutex<HashMap<IpAddr, Weak<AtomicBool>>>,
}

pub struct DnsLease {
    _host: Arc<Host>,
    stale: Arc<AtomicBool>,
}

impl DnsLease {
    pub fn staleness(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.stale)
    }

    pub fn is_stale(&self) -> bool {
        self.stale.load(Ordering::Relaxed)
    }
}

impl DnsCache {
    /// The connection has already established which IP actually accepted it.
    pub fn watch(&self, name: &str, peer: Option<SocketAddr>, ttl: Duration) -> Option<DnsLease> {
        let address = peer?.ip();
        if name.parse::<IpAddr>().is_ok() {
            return None;
        }
        let mut hosts = self.hosts.lock().unwrap_or_else(PoisonError::into_inner);
        let host = match hosts.get(name).and_then(Weak::upgrade) {
            Some(host) => host,
            None => {
                hosts.retain(|_, host| host.strong_count() != 0);
                let host = Arc::new(Host::default());
                hosts.insert(name.to_owned(), Arc::downgrade(&host));
                tokio::spawn(refresh(name.to_owned(), Arc::downgrade(&host), ttl));
                host
            }
        };
        Some(host.watch(address))
    }
}

impl Host {
    fn watch(self: &Arc<Self>, address: IpAddr) -> DnsLease {
        let mut addresses = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let entry = addresses.entry(address).or_default();
        let stale = entry.upgrade().unwrap_or_else(|| {
            let flag = Arc::new(AtomicBool::new(false));
            *entry = Arc::downgrade(&flag);
            flag
        });
        DnsLease {
            _host: self.clone(),
            stale,
        }
    }

    fn update(&self, current: &HashSet<IpAddr>) {
        let mut addresses = self
            .addresses
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        addresses.retain(|address, entry| {
            let Some(flag) = entry.upgrade() else {
                return false;
            };
            if current.contains(address) {
                return true;
            }
            flag.store(true, Ordering::Relaxed);
            false
        });
    }
}

async fn refresh(name: String, host: Weak<Host>, ttl: Duration) {
    // A zero TTL disables caching. Limit background lookups to the janitor cadence.
    let interval = if ttl.is_zero() {
        Duration::from_secs(1)
    } else {
        ttl
    };
    loop {
        tokio::time::sleep(interval).await;
        if host.strong_count() == 0 {
            return;
        }
        let Ok(addresses) = tokio::net::lookup_host((name.as_str(), 0)).await else {
            continue;
        };
        let Some(host) = host.upgrade() else {
            return;
        };
        host.update(&addresses.map(|address| address.ip()).collect());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn refresh_expires_a_peer_that_localhost_no_longer_resolves_to() {
        let cache = DnsCache::default();
        let ttl = Duration::from_millis(10);
        let current = tokio::net::lookup_host(("localhost", 5432))
            .await
            .unwrap()
            .next()
            .unwrap();
        let old = cache
            .watch("localhost", Some("192.0.2.17:5432".parse().unwrap()), ttl)
            .unwrap();
        let retained = cache.watch("localhost", Some(current), ttl).unwrap();
        tokio::time::timeout(Duration::from_secs(3), async {
            while !old.is_stale() {
                tokio::time::sleep(ttl).await;
            }
        })
        .await
        .unwrap();
        assert!(!retained.is_stale());
        assert!(cache.watch("127.0.0.1", Some(current), ttl).is_none());
        assert!(cache.watch("/var/run/postgresql", None, ttl).is_none());
    }

    #[test]
    fn only_connections_to_removed_ips_retire_even_if_the_address_returns() {
        let a = IpAddr::from([127, 0, 0, 1]);
        let b = IpAddr::from([127, 0, 0, 2]);
        let host = Arc::new(Host::default());
        let old = host.watch(a);
        let another = host.watch(a);
        let retained = host.watch(b);
        host.update(&HashSet::from([b]));
        assert!(old.is_stale() && another.is_stale());
        assert!(!retained.is_stale());
        host.update(&HashSet::from([a, b]));
        assert!(!host.watch(a).is_stale());
        assert!(old.is_stale());
    }
}
