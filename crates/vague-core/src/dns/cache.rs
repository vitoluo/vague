use std::{num::NonZeroUsize, sync::Mutex, time::Duration};

use dnsbox::Message;
use lru::LruCache;
use tokio::time::Instant;

const CAPACITY: usize = 8192;
const CAPACITY_NON_ZERO: NonZeroUsize = NonZeroUsize::MIN.saturating_add(CAPACITY - 1);
const MAX_TTL: Duration = Duration::from_secs(86_400);

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub(crate) struct CacheKey {
    pub(crate) qname: String,
    pub(crate) qtype: u16,
}

struct Entry {
    response: Vec<u8>,
    cached_at: Instant,
    expires_at: Instant,
}

struct CacheState {
    entries: LruCache<CacheKey, Entry>,
    epoch: u64,
}

pub(crate) struct DnsCache {
    state: Mutex<CacheState>,
}

impl DnsCache {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(CacheState {
                entries: LruCache::new(CAPACITY_NON_ZERO),
                epoch: 0,
            }),
        }
    }

    fn lock_state(&self) -> std::sync::MutexGuard<'_, CacheState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn epoch(&self) -> u64 {
        self.lock_state().epoch
    }

    pub(crate) fn clear(&self) {
        let mut state = self.lock_state();
        state.entries.clear();
        state.epoch = state.epoch.wrapping_add(1);
    }

    pub(crate) fn get(&self, key: &CacheKey, now: Instant) -> Option<(Vec<u8>, Duration)> {
        let mut state = self.lock_state();
        let hit = {
            let entry = state.entries.get(key)?;
            (now < entry.expires_at).then(|| {
                (
                    entry.response.clone(),
                    now.saturating_duration_since(entry.cached_at),
                )
            })
        };
        if hit.is_none() {
            state.entries.pop(key);
        }
        hit
    }

    #[cfg(test)]
    pub(crate) fn insert(
        &self,
        key: CacheKey,
        response: Vec<u8>,
        cached_at: Instant,
        ttl: Duration,
    ) {
        if ttl.is_zero() {
            return;
        }
        let mut state = self.lock_state();
        put_entry(&mut state.entries, key, response, cached_at, ttl);
    }

    /// 仅在缓存代次仍等于 `expected_epoch` 时写入条目，防止配置重载后旧响应回填新缓存。
    pub(crate) fn insert_if_epoch(
        &self,
        expected_epoch: u64,
        key: CacheKey,
        response: Vec<u8>,
        cached_at: Instant,
        ttl: Duration,
    ) -> bool {
        if ttl.is_zero() {
            return false;
        }
        let mut state = self.lock_state();
        if state.epoch != expected_epoch {
            return false;
        }
        put_entry(&mut state.entries, key, response, cached_at, ttl);
        true
    }
}

fn put_entry(
    entries: &mut LruCache<CacheKey, Entry>,
    key: CacheKey,
    response: Vec<u8>,
    cached_at: Instant,
    ttl: Duration,
) {
    if entries.len() == CAPACITY {
        let expired = entries
            .iter()
            .filter_map(|(key, entry)| (cached_at >= entry.expires_at).then_some(key.clone()))
            .collect::<Vec<_>>();
        for key in expired {
            entries.pop(&key);
        }
    }
    entries.put(
        key,
        Entry {
            response,
            cached_at,
            expires_at: cached_at + ttl.min(MAX_TTL),
        },
    );
}

pub(crate) fn response_ttl_from_message(message: &Message<'_>) -> Option<Duration> {
    let mut min_ttl = None;
    for record in message.records() {
        let (_, record) = record.ok()?;
        let ttl = record.ttl();
        let rtype = record.rtype().get();
        // OPT与TSIG的TTL字段不是资源记录缓存TTL。
        let is_meta = rtype == 41 || rtype == 250;
        if is_meta {
            continue;
        }
        if ttl == 0 {
            return None;
        }
        min_ttl = Some(min_ttl.map_or(ttl, |current: u32| current.min(ttl)));
    }

    min_ttl.map(|ttl| Duration::from_secs(u64::from(ttl)).min(MAX_TTL))
}

#[cfg(test)]
#[path = "cache_test.rs"]
mod tests;
