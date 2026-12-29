use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Mutex},
};

use anyhow::{Result, anyhow};
use arc_swap::ArcSwap;
use lru::LruCache;
use tokio::sync::watch;
use vague_rule::FakeIpPools;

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

struct AddressPool {
    family: AddressFamily,
    start: u128,
    end_inclusive: u128,
    next: u128,
    reserved: Option<u128>,
    by_ip: LruCache<IpAddr, Arc<str>>,
    by_domain: HashMap<Arc<str>, IpAddr>,
}

impl AddressPool {
    fn new(
        family: AddressFamily,
        start: u128,
        end_inclusive: u128,
        reserved: Option<u128>,
    ) -> Self {
        Self {
            family,
            start,
            end_inclusive,
            next: start,
            reserved,
            by_ip: LruCache::unbounded(),
            by_domain: HashMap::new(),
        }
    }

    fn from_v4_pool(pools: &FakeIpPools) -> Self {
        let start = u32::from(pools.alloc_v4_start()) as u128;
        let end_inclusive = u32::from(pools.alloc_v4_end()) as u128;
        Self::new(AddressFamily::Ipv4, start, end_inclusive, None)
    }

    fn from_v6_pool(pools: &FakeIpPools) -> Self {
        let start = u128::from(pools.alloc_v6_start());
        let end_inclusive = u128::from(pools.alloc_v6_end());
        Self::new(AddressFamily::Ipv6, start, end_inclusive, None)
    }

    fn address(&self, value: u128) -> IpAddr {
        match self.family {
            AddressFamily::Ipv4 => IpAddr::V4(Ipv4Addr::from(value as u32)),
            AddressFamily::Ipv6 => IpAddr::V6(Ipv6Addr::from(value)),
        }
    }

    fn get_ip(&mut self, domain: &str) -> Option<IpAddr> {
        let ip = *self.by_domain.get(domain)?;
        // 刷新 by_ip 的 LRU 顺序，避免热点域名被提前淘汰。
        self.by_ip.promote(&ip);
        Some(ip)
    }

    fn get_domain(&mut self, ip: IpAddr) -> Option<String> {
        self.by_ip.get(&ip).map(std::string::ToString::to_string)
    }

    fn allocate(&mut self, domain: String) -> Result<IpAddr> {
        let ip = match self.next_free_ip() {
            Some(ip) => ip,
            None => {
                let (ip, evicted_domain) = self
                    .by_ip
                    .pop_lru()
                    .ok_or_else(|| anyhow!("Fake-IP地址池没有可用地址"))?;
                self.by_domain.remove(&evicted_domain);
                ip
            }
        };

        let domain: Arc<str> = Arc::from(domain);
        self.by_domain.insert(Arc::clone(&domain), ip);
        self.by_ip.put(ip, domain);
        Ok(ip)
    }

    fn next_free_ip(&mut self) -> Option<IpAddr> {
        let reserved_in_range = u128::from(self.reserved.is_some_and(|reserved| {
            reserved >= self.start && reserved <= self.end_inclusive
        }));
        let capacity = self
            .end_inclusive
            .saturating_sub(self.start)
            .saturating_add(1)
            .saturating_sub(reserved_in_range);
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
            self.next = if value >= self.end_inclusive {
                self.start
            } else {
                value.saturating_add(1)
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

    #[cfg(test)]
    fn remove(&mut self, ip: IpAddr) {
        if let Some(domain) = self.by_ip.pop(&ip) {
            self.by_domain.remove(&domain);
        }
    }
}

struct State {
    ipv4: AddressPool,
    ipv6: AddressPool,
}

impl State {
    fn from_pools(pools: &FakeIpPools) -> Self {
        Self {
            ipv4: AddressPool::from_v4_pool(pools),
            ipv6: AddressPool::from_v6_pool(pools),
        }
    }
}

/// 进程内Fake-IP管理器；按纯容量 LRU 回收映射，支持动态切换地址池。
pub struct FakeIpManager {
    pools: ArcSwap<FakeIpPools>,
    pool_revision: watch::Sender<u64>,
    state: Mutex<State>,
}

impl FakeIpManager {
    /// 使用指定双栈 Fake-IP 地址池构造管理器。
    pub fn with_pools(pools: FakeIpPools) -> Self {
        let (pool_revision, _) = watch::channel(0);
        Self {
            pools: ArcSwap::from_pointee(pools),
            pool_revision,
            state: Mutex::new(State::from_pools(&pools)),
        }
    }

    /// 无锁读取当前生效的 Fake-IP 地址池。
    pub fn pools(&self) -> FakeIpPools {
        *self.pools.load_full()
    }

    /// 无锁判断地址是否落在当前 Fake-IP 地址池内。
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.pools.load().contains(ip)
    }

    /// 无锁判断地址是否落在当前可分配 Fake-IP 范围内（不含 TUN 本机与 DNS endpoint）。
    pub fn contains_allocatable(&self, ip: IpAddr) -> bool {
        self.pools.load().contains_allocatable(ip)
    }

    /// 在持锁期间原子比对并切换地址池、清空双栈映射且递增 `pool_revision`。
    pub fn reconfigure(&self, next: FakeIpPools) -> bool {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *self.pools.load_full() == next {
            return false;
        }
        self.pools.store(Arc::new(next));
        *state = State::from_pools(&next);
        self.pool_revision
            .send_modify(|rev| *rev = rev.wrapping_add(1));
        true
    }

    /// 订阅地址池变更版本号。
    pub fn subscribe_pool_revision(&self) -> watch::Receiver<u64> {
        self.pool_revision.subscribe()
    }

    /// 返回当前地址池变更版本号。
    pub fn pool_revision(&self) -> u64 {
        *self.pool_revision.borrow()
    }

    /// 获取域名对应的Fake-IP；命中则刷新 LRU 顺序，池满时按 LRU 淘汰最久未用映射。
    pub fn get_ip(&self, domain: &str, record_type: RecordType) -> Result<IpAddr> {
        let domain = domain.trim_end_matches('.').to_lowercase();
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Fake-IP状态锁已中毒"))?;
        let pool = match record_type {
            RecordType::A => &mut state.ipv4,
            RecordType::Aaaa => &mut state.ipv6,
        };

        if let Some(ip) = pool.get_ip(&domain) {
            return Ok(ip);
        }
        pool.allocate(domain)
    }

    /// 查询Fake-IP对应的域名；命中则刷新 LRU 顺序。
    pub fn get_domain(&self, ip: IpAddr) -> Result<String> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow!("Fake-IP状态锁已中毒"))?;
        let domain = match ip {
            IpAddr::V4(_) => state.ipv4.get_domain(ip),
            IpAddr::V6(_) => state.ipv6.get_domain(ip),
        };
        domain.ok_or_else(|| anyhow!("Fake-IP映射不存在"))
    }
}

impl Default for FakeIpManager {
    fn default() -> Self {
        Self::with_pools(FakeIpPools::default())
    }
}

#[cfg(test)]
#[path = "fake_ip_test.rs"]
mod tests;
