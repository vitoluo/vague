use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use anyhow::{Result, anyhow};
use lru::LruCache;
use tokio::{
    task::JoinHandle,
    time::{Instant, interval_at},
};

const LEASE: Duration = Duration::from_secs(5 * 60);
const FORWARD_REUSE_THRESHOLD: Duration = Duration::from_secs(10);
const CLEANUP_INTERVAL: Duration = Duration::from_secs(60);

/// DNS查询记录类型。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RecordType {
    A,
    Aaaa,
}

#[derive(Clone, Copy)]
enum AddressFamily {
    Ipv4,
    Ipv6,
}

struct Mapping {
    domain: Arc<str>,
    expires_at: Instant,
}

struct AddressPool {
    family: AddressFamily,
    start: u128,
    end_exclusive: u128,
    next: u128,
    reserved: Option<u128>,
    by_ip: LruCache<IpAddr, Mapping>,
    by_domain: HashMap<Arc<str>, IpAddr>,
}

impl AddressPool {
    fn new(
        family: AddressFamily,
        start: u128,
        end_exclusive: u128,
        reserved: Option<u128>,
    ) -> Self {
        Self {
            family,
            start,
            end_exclusive,
            next: start,
            reserved,
            by_ip: LruCache::unbounded(),
            by_domain: HashMap::new(),
        }
    }

    fn ipv4() -> Self {
        let start = u32::from(Ipv4Addr::new(198, 18, 0, 0)) as u128 + 10;
        let broadcast = u32::from(Ipv4Addr::new(198, 19, 255, 255)) as u128;
        Self::new(AddressFamily::Ipv4, start, broadcast + 1, Some(broadcast))
    }

    fn ipv6() -> Self {
        let base = u128::from(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0));
        Self::new(AddressFamily::Ipv6, base + 10, base + (1_u128 << 80), None)
    }

    fn address(&self, value: u128) -> IpAddr {
        match self.family {
            AddressFamily::Ipv4 => IpAddr::V4(Ipv4Addr::from(value as u32)),
            AddressFamily::Ipv6 => IpAddr::V6(Ipv6Addr::from(value)),
        }
    }

    fn get_ip(&mut self, domain: &str, now: Instant) -> Option<IpAddr> {
        let ip = *self.by_domain.get(domain)?;
        let Some(mapping) = self.by_ip.get_mut(&ip) else {
            self.by_domain.remove(domain);
            return None;
        };

        if mapping.expires_at.saturating_duration_since(now) < FORWARD_REUSE_THRESHOLD {
            self.remove(ip);
            return None;
        }

        mapping.expires_at = now + LEASE;
        Some(ip)
    }

    fn get_domain(&mut self, ip: IpAddr, now: Instant) -> Option<String> {
        let domain = {
            let mapping = self.by_ip.get_mut(&ip)?;
            if now >= mapping.expires_at {
                None
            } else {
                mapping.expires_at = now + LEASE;
                Some(mapping.domain.to_string())
            }
        };
        if domain.is_none() {
            self.remove(ip);
        }
        domain
    }

    fn allocate(&mut self, domain: String, now: Instant) -> Result<IpAddr> {
        let ip = match self.next_free_ip() {
            Some(ip) => ip,
            None => {
                self.remove_expired(now);
                match self.next_free_ip() {
                    Some(ip) => ip,
                    None => {
                        let (ip, mapping) = self
                            .by_ip
                            .pop_lru()
                            .ok_or_else(|| anyhow!("Fake-IP地址池没有可用地址"))?;
                        self.by_domain.remove(&mapping.domain);
                        ip
                    }
                }
            }
        };

        let domain: Arc<str> = Arc::from(domain);
        self.by_domain.insert(Arc::clone(&domain), ip);
        self.by_ip.put(
            ip,
            Mapping {
                domain,
                expires_at: now + LEASE,
            },
        );
        Ok(ip)
    }

    fn next_free_ip(&mut self) -> Option<IpAddr> {
        let capacity =
            self.end_exclusive.saturating_sub(self.start)
                - u128::from(self.reserved.is_some_and(|reserved| {
                    reserved >= self.start && reserved < self.end_exclusive
                }));
        if self.by_ip.len() as u128 >= capacity {
            return None;
        }

        let attempts = self
            .by_ip
            .len()
            .saturating_add(usize::from(self.reserved.is_some()))
            .saturating_add(1);
        for _ in 0..attempts {
            let value = self.next;
            self.next = if value + 1 >= self.end_exclusive {
                self.start
            } else {
                value + 1
            };

            if self.reserved == Some(value) {
                continue;
            }

            let ip = self.address(value);
            if !self.by_ip.contains(&ip) {
                return Some(ip);
            }
        }
        None
    }

    fn remove_expired(&mut self, now: Instant) {
        let expired = self
            .by_ip
            .iter()
            .filter_map(|(ip, mapping)| (now >= mapping.expires_at).then_some(*ip))
            .collect::<Vec<_>>();
        for ip in expired {
            self.remove(ip);
        }
    }

    fn remove(&mut self, ip: IpAddr) {
        if let Some(mapping) = self.by_ip.pop(&ip) {
            self.by_domain.remove(&mapping.domain);
        }
    }
}

struct State {
    ipv4: AddressPool,
    ipv6: AddressPool,
}

impl State {
    fn new() -> Self {
        Self {
            ipv4: AddressPool::ipv4(),
            ipv6: AddressPool::ipv6(),
        }
    }

    fn cleanup_expired(&mut self, now: Instant) {
        self.ipv4.remove_expired(now);
        self.ipv6.remove_expired(now);
    }
}

/// 进程内Fake-IP管理器；调用方可用`Arc`共享同一实例。
pub struct FakeIpManager {
    state: Arc<Mutex<State>>,
    cleanup_task: JoinHandle<()>,
}

impl FakeIpManager {
    fn spawn(state: State) -> Self {
        let state = Arc::new(Mutex::new(state));
        let weak_state = Arc::downgrade(&state);
        let first_tick = Instant::now() + CLEANUP_INTERVAL;
        let cleanup_task = tokio::spawn(cleanup_loop(weak_state, first_tick));
        Self {
            state,
            cleanup_task,
        }
    }

    /// 获取域名对应的Fake-IP；成功命中或创建映射时租约为5分钟。
    pub fn get_ip(&self, domain: &str, record_type: RecordType) -> Result<IpAddr> {
        let domain = domain.trim_end_matches('.').to_lowercase();
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Fake-IP状态锁已中毒"))?;
        let now = Instant::now();
        let pool = match record_type {
            RecordType::A => &mut state.ipv4,
            RecordType::Aaaa => &mut state.ipv6,
        };

        if let Some(ip) = pool.get_ip(&domain, now) {
            return Ok(ip);
        }
        pool.allocate(domain, now)
    }

    /// 查询Fake-IP对应的域名；成功命中时将租约重置为5分钟。
    pub fn get_domain(&self, ip: IpAddr) -> Result<String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Fake-IP状态锁已中毒"))?;
        let now = Instant::now();
        let domain = match ip {
            IpAddr::V4(_) => state.ipv4.get_domain(ip, now),
            IpAddr::V6(_) => state.ipv6.get_domain(ip, now),
        };
        domain.ok_or_else(|| anyhow!("Fake-IP映射不存在"))
    }
}

impl Default for FakeIpManager {
    fn default() -> Self {
        Self::spawn(State::new())
    }
}

impl Drop for FakeIpManager {
    fn drop(&mut self) {
        self.cleanup_task.abort();
    }
}

async fn cleanup_loop(state: Weak<Mutex<State>>, first_tick: Instant) {
    let mut interval = interval_at(first_tick, CLEANUP_INTERVAL);
    loop {
        interval.tick().await;
        let Some(state) = state.upgrade() else {
            break;
        };
        let Ok(mut state) = state.lock() else {
            crate::log::error(format_args!("Fake-IP 后台清理因状态锁中毒而停止"));
            break;
        };
        let now = Instant::now();
        state.cleanup_expired(now);
    }
}

#[cfg(test)]
#[path = "fake_ip_test.rs"]
mod tests;
