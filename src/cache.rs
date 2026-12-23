//! Bounded LRU response cache with per-record TTL handling.

use std::collections::HashMap;
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Entry {
    pub packet: Vec<u8>,
    pub expires: Instant,
    last_used: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub expired: u64,
    pub stale_hits: u64,
}

/// Least-recently-used cache. Capacity and lifetimes are enforced by the proxy.
///
/// Expired entries are retained for a short grace window so the proxy can keep
/// answering from cache when every upstream is unreachable (for example, while
/// the machine is offline). `get_stale` serves those entries on demand.
#[derive(Debug)]
pub struct Cache {
    entries: HashMap<Vec<u8>, Entry>,
    max_entries: usize,
    max_ttl: Duration,
    negative_ttl: Duration,
    stale_grace: Duration,
    clock: u64,
    stats: Stats,
}

impl Cache {
    pub fn new(max_entries: usize, max_ttl: Duration, negative_ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            max_entries: max_entries.max(1),
            max_ttl,
            negative_ttl,
            stale_grace: Duration::ZERO,
            clock: 0,
            stats: Stats::default(),
        }
    }

    /// Allow expired entries to be served for up to `grace` after expiry.
    pub fn set_stale_grace(&mut self, grace: Duration) {
        self.stale_grace = grace;
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn stats(&self) -> Stats {
        self.stats
    }

    /// Return a stored response if it is still fresh.
    pub fn get(&mut self, key: &[u8], now: Instant) -> Option<Vec<u8>> {
        match self.entries.get(key) {
            Some(entry) if entry.expires > now => {
                self.clock += 1;
                let mut updated = entry.clone();
                updated.last_used = self.clock;
                let packet = updated.packet.clone();
                self.entries.insert(key.to_vec(), updated);
                self.stats.hits += 1;
                Some(packet)
            }
            Some(_) => {
                self.entries.remove(key);
                self.stats.expired += 1;
                self.stats.misses += 1;
                None
            }
            None => {
                self.stats.misses += 1;
                None
            }
        }
    }

    /// Return a stored response even if it has expired, as long as it is still
    /// within the stale grace window. Used when every upstream fails so the
    /// proxy can keep answering from cache while offline.
    pub fn get_stale(&mut self, key: &[u8], now: Instant) -> Option<Vec<u8>> {
        match self.entries.get(key) {
            Some(entry) if entry.expires <= now && now.duration_since(entry.expires) <= self.stale_grace => {
                self.clock += 1;
                let mut updated = entry.clone();
                updated.last_used = self.clock;
                let packet = updated.packet.clone();
                self.entries.insert(key.to_vec(), updated);
                self.stats.stale_hits += 1;
                Some(packet)
            }
            // A fresh entry is also acceptable to serve as a fallback.
            Some(entry) if entry.expires > now => {
                self.clock += 1;
                let mut updated = entry.clone();
                updated.last_used = self.clock;
                let packet = updated.packet.clone();
                self.entries.insert(key.to_vec(), updated);
                self.stats.stale_hits += 1;
                Some(packet)
            }
            _ => None,
        }
    }

    /// Store a response using the TTL advertised by the upstream resolver.
    ///
    /// `ttl` is clamped to the configured ceiling; negative answers use the
    /// shorter negative cache lifetime so blocked or removed names recover.
    pub fn insert(&mut self, key: Vec<u8>, packet: Vec<u8>, ttl: Option<u32>, negative: bool) {
        let lifetime = match ttl {
            Some(seconds) => Duration::from_secs(u64::from(seconds)),
            None => Duration::ZERO,
        };
        let lifetime = if negative {
            lifetime.min(self.negative_ttl)
        } else {
            lifetime.min(self.max_ttl)
        };
        if lifetime.is_zero() {
            self.entries.remove(&key);
            return;
        }
        self.clock += 1;
        self.entries.insert(
            key,
            Entry {
                packet,
                expires: Instant::now() + lifetime,
                last_used: self.clock,
            },
        );
        self.evict_if_needed();
    }

    /// Drop entries whose lifetime and stale grace window have both elapsed.
    pub fn prune(&mut self, now: Instant) {
        let grace = self.stale_grace;
        self.entries
            .retain(|_, entry| entry.expires + grace > now);
    }

    fn evict_if_needed(&mut self) {
        while self.entries.len() > self.max_entries {
            let victim = self
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone());
            match victim {
                Some(key) => {
                    self.entries.remove(&key);
                    self.stats.evictions += 1;
                }
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(payload: &[u8]) -> Vec<u8> {
        payload.to_vec()
    }

    #[test]
    fn stores_and_returns_fresh_entries() {
        let mut cache = Cache::new(4, Duration::from_secs(60), Duration::from_secs(30));
        cache.insert(b"k1".to_vec(), entry(b"v1"), Some(60), false);
        assert_eq!(cache.get(b"k1", Instant::now()).as_deref(), Some(&b"v1"[..]));
        assert_eq!(cache.stats().hits, 1);
    }

    #[test]
    fn expires_entries_by_ttl() {
        let mut cache = Cache::new(4, Duration::from_secs(60), Duration::from_secs(30));
        cache.insert(b"k1".to_vec(), entry(b"v1"), Some(0), false);
        assert!(cache.get(b"k1", Instant::now()).is_none());
        assert_eq!(cache.stats().misses, 1);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn clamps_ttl_to_ceiling() {
        let mut cache = Cache::new(4, Duration::from_secs(5), Duration::from_secs(2));
        cache.insert(b"k1".to_vec(), entry(b"v1"), Some(3600), false);
        let far_future = Instant::now() + Duration::from_secs(6);
        assert!(cache.get(b"k1", far_future).is_none());
    }

    #[test]
    fn negative_ttl_is_shorter() {
        let mut cache = Cache::new(4, Duration::from_secs(60), Duration::from_secs(3));
        cache.insert(b"nx".to_vec(), entry(b"v"), Some(3600), true);
        let later = Instant::now() + Duration::from_secs(4);
        assert!(cache.get(b"nx", later).is_none());
    }

    #[test]
    fn evicts_least_recently_used() {
        let mut cache = Cache::new(2, Duration::from_secs(60), Duration::from_secs(30));
        cache.insert(b"a".to_vec(), entry(b"1"), Some(60), false);
        cache.insert(b"b".to_vec(), entry(b"2"), Some(60), false);
        assert!(cache.get(b"a", Instant::now()).is_some());
        cache.insert(b"c".to_vec(), entry(b"3"), Some(60), false);
        assert_eq!(cache.len(), 2);
        assert!(cache.get(b"a", Instant::now()).is_some());
        assert!(cache.get(b"b", Instant::now()).is_none());
        assert_eq!(cache.stats().evictions, 1);
    }

    #[test]
    fn prune_removes_stale_entries() {
        let mut cache = Cache::new(4, Duration::from_secs(60), Duration::from_secs(30));
        cache.insert(b"a".to_vec(), entry(b"1"), Some(1), false);
        cache.insert(b"b".to_vec(), entry(b"2"), Some(600), false);
        cache.prune(Instant::now() + Duration::from_secs(2));
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn zero_ttl_is_not_cached() {
        let mut cache = Cache::new(4, Duration::from_secs(60), Duration::from_secs(30));
        cache.insert(b"a".to_vec(), entry(b"v"), None, false);
        assert_eq!(cache.len(), 0);
    }

    #[test]
    fn serves_stale_entry_within_grace() {
        let mut cache = Cache::new(4, Duration::from_secs(60), Duration::from_secs(30));
        cache.set_stale_grace(Duration::from_secs(120));
        cache.insert(b"k".to_vec(), entry(b"v"), Some(1), false);
        // Past the entry TTL but inside the grace window.
        let later = Instant::now() + Duration::from_secs(30);
        assert_eq!(cache.get_stale(b"k", later).as_deref(), Some(&b"v"[..]));
        assert_eq!(cache.stats().stale_hits, 1);
    }

    #[test]
    fn stale_entry_beyond_grace_is_not_served() {
        let mut cache = Cache::new(4, Duration::from_secs(60), Duration::from_secs(30));
        cache.set_stale_grace(Duration::from_secs(10));
        cache.insert(b"k".to_vec(), entry(b"v"), Some(1), false);
        let far_future = Instant::now() + Duration::from_secs(60);
        assert!(cache.get_stale(b"k", far_future).is_none());
    }

    #[test]
    fn prune_keeps_entries_within_grace() {
        let mut cache = Cache::new(4, Duration::from_secs(60), Duration::from_secs(30));
        cache.set_stale_grace(Duration::from_secs(30));
        cache.insert(b"k".to_vec(), entry(b"v"), Some(1), false);
        let now = Instant::now();
        // Expired but within grace: kept.
        cache.prune(now + Duration::from_secs(20));
        assert_eq!(cache.len(), 1);
        // Beyond grace: dropped.
        cache.prune(now + Duration::from_secs(40));
        assert_eq!(cache.len(), 0);
    }
}