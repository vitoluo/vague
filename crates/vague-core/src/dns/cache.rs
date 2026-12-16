use std::{num::NonZeroUsize, sync::Mutex, time::Duration};

use dnsbox::Message;
use lru::LruCache;
use tokio::time::Instant;

const CAPACITY: usize = 8192;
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

pub(crate) struct DnsCache {
    entries: Mutex<LruCache<CacheKey, Entry>>,
}

impl DnsCache {
    pub(crate) fn new() -> Self {
        Self {
            entries: Mutex::new(LruCache::new(NonZeroUsize::new(CAPACITY).unwrap())),
        }
    }

    pub(crate) fn get(&self, key: &CacheKey, now: Instant) -> Option<(Vec<u8>, Duration)> {
        let mut entries = self.entries.lock().ok()?;
        let hit = {
            let entry = entries.get(key)?;
            (now < entry.expires_at).then(|| {
                (
                    entry.response.clone(),
                    now.saturating_duration_since(entry.cached_at),
                )
            })
        };
        if hit.is_none() {
            entries.pop(key);
        }
        hit
    }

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

        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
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
}

pub(crate) fn response_ttl(response: &[u8]) -> Option<Duration> {
    let message = Message::parse_validated(response).ok()?;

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
