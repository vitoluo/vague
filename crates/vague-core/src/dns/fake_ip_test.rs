use super::*;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::advance;

fn test_manager(v4_start: u128, v4_end: u128, v6_start: u128, v6_end: u128) -> FakeIpManager {
    let mut state = State::from_pools(&FakeIpPools::default());
    state.ipv4 = AddressPool::new(AddressFamily::Ipv4, v4_start, v4_end - 1, None);
    state.ipv6 = AddressPool::new(AddressFamily::Ipv6, v6_start, v6_end - 1, None);
    let (pool_revision, _) = watch::channel(0);
    FakeIpManager {
        pools: ArcSwap::from_pointee(FakeIpPools::default()),
        pool_revision,
        state: Mutex::new(state),
    }
}

fn v4(value: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(value))
}

fn v6(value: u128) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(value))
}

#[test]
fn default_works_without_tokio_runtime_and_normalizes_domains() {
    let v4_base = u32::from(Ipv4Addr::new(198, 18, 0, 0));
    let v6_base = u128::from(Ipv6Addr::new(0x2001, 2, 0, 0, 0, 0, 0, 0));
    let manager = FakeIpManager::default();

    let first_v4 = manager.get_ip("MiXeD.Example.", RecordType::A).unwrap();
    assert_eq!(first_v4, v4(v4_base + 10));
    assert_eq!(
        manager.get_ip("mixed.example", RecordType::A).unwrap(),
        first_v4
    );
    let first_v6 = manager
        .get_ip("MIXED.EXAMPLE...", RecordType::Aaaa)
        .unwrap();
    assert_eq!(first_v6, v6(v6_base + 10));
    assert_eq!(manager.get_domain(first_v4).unwrap(), "mixed.example");
    assert_eq!(manager.get_domain(first_v6).unwrap(), "mixed.example");
    for offset in 1..10 {
        let domain = format!("pool-{offset}.test");
        assert_eq!(
            manager.get_ip(&domain, RecordType::A).unwrap(),
            v4(v4_base + 10 + offset)
        );
        assert_eq!(
            manager.get_ip(&domain, RecordType::Aaaa).unwrap(),
            v6(v6_base + 10 + offset as u128)
        );
    }

    let mut ipv6 = AddressPool::from_v6_pool(&FakeIpPools::default());
    let ipv6_end = v6_base + (1_u128 << 80);
    assert_eq!(ipv6.start, v6_base + 10);
    assert_eq!(
        ipv6.address(ipv6_end - 1),
        IpAddr::V6(Ipv6Addr::new(
            0x2001, 2, 0, 0xffff, 0xffff, 0xffff, 0xffff, 0xffff
        ))
    );
    ipv6.start = ipv6_end - 2;
    ipv6.next = ipv6.start;
    let first = ipv6.next_free_ip().unwrap();
    ipv6.by_ip.put(first, "first-v6".into());
    let last = ipv6.next_free_ip().unwrap();
    assert_eq!(last, ipv6.address(ipv6_end - 1));
    ipv6.by_ip.put(last, "last-v6".into());
    ipv6.remove(first);
    assert_eq!(ipv6.next_free_ip(), Some(first));

    let start = 10_u128;
    let mut wrapped = AddressPool::new(AddressFamily::Ipv4, start, start + 3, Some(start + 1));
    for (value, domain) in [(start, "one"), (start + 2, "two")] {
        let ip = v4(value as u32);
        let domain: Arc<str> = domain.into();
        wrapped.by_domain.insert(Arc::clone(&domain), ip);
        wrapped.by_ip.put(ip, domain);
    }
    wrapped.next = start;
    assert_eq!(wrapped.next_free_ip(), Some(v4((start + 3) as u32)));
    assert_eq!(wrapped.next, start);
}

#[test]
fn reconfigure_switches_pools_clears_mappings_and_bumps_revision() {
    let manager = FakeIpManager::default();
    let old_ip = manager.get_ip("alpha.test", RecordType::A).unwrap();
    assert!(manager.contains(old_ip));
    assert_eq!(manager.pool_revision(), 0);

    // 相同配置不重置、不递增版本号。
    assert!(!manager.reconfigure(FakeIpPools::default()));
    assert_eq!(manager.pool_revision(), 0);
    assert_eq!(manager.get_domain(old_ip).unwrap(), "alpha.test");

    let next_pools = FakeIpPools::from_nets(
        vague_rule::parse_fake_ipv4_pool("100.64.0.0/10").unwrap(),
        vague_rule::parse_fake_ipv6_pool("fd00:2::/64").unwrap(),
    );
    let mut rx = manager.subscribe_pool_revision();
    assert!(manager.reconfigure(next_pools));
    assert_eq!(manager.pool_revision(), 1);
    assert_eq!(*rx.borrow_and_update(), 1);
    assert!(manager.get_domain(old_ip).is_err());
    assert!(!manager.contains(old_ip));
    let new_ip = manager.get_ip("alpha.test", RecordType::A).unwrap();
    assert_eq!(new_ip, IpAddr::V4(Ipv4Addr::new(100, 64, 0, 10)));
    assert!(manager.contains(new_ip));
}

#[test]
fn address_pool_handles_u128_max_inclusive_without_overflow() {
    let mut pool = AddressPool::new(AddressFamily::Ipv6, u128::MAX - 1, u128::MAX, None);
    let first = pool.next_free_ip().unwrap();
    assert_eq!(first, v6(u128::MAX - 1));
    pool.by_ip.put(first, "a".into());
    let second = pool.next_free_ip().unwrap();
    assert_eq!(second, v6(u128::MAX));
    pool.by_ip.put(second, "b".into());
    assert_eq!(pool.next_free_ip(), None);
}

#[tokio::test(start_paused = true)]
async fn mappings_remain_resolvable_after_five_minutes_when_pool_is_not_full() {
    let manager = FakeIpManager::default();
    let ip_v4 = manager.get_ip("long-lived.test", RecordType::A).unwrap();
    let ip_v6 = manager.get_ip("long-lived.test", RecordType::Aaaa).unwrap();

    advance(Duration::from_secs(10 * 60)).await;
    assert_eq!(manager.get_domain(ip_v4).unwrap(), "long-lived.test");
    assert_eq!(manager.get_domain(ip_v6).unwrap(), "long-lived.test");
    assert_eq!(
        manager.get_ip("long-lived.test", RecordType::A).unwrap(),
        ip_v4
    );
    assert!(manager.get_domain(v4(0x01020304)).is_err());
}

#[test]
fn full_pool_evicts_lru_and_removes_domain_index() {
    let manager = test_manager(1, 3, 20, 21);
    let ipv6 = manager.get_ip("ipv6", RecordType::Aaaa).unwrap();
    let first = manager.get_ip("first", RecordType::A).unwrap();
    let second = manager.get_ip("second", RecordType::A).unwrap();
    assert_eq!(manager.get_ip("first", RecordType::A).unwrap(), first);
    let third = manager.get_ip("third", RecordType::A).unwrap();
    assert_eq!(third, second);
    assert!(
        !manager
            .state
            .lock()
            .unwrap()
            .ipv4
            .by_domain
            .contains_key("second")
    );
    assert_eq!(manager.get_domain(first).unwrap(), "first");
    assert_eq!(manager.get_domain(third).unwrap(), "third");

    let fourth = manager.get_ip("fourth", RecordType::A).unwrap();
    assert_eq!(fourth, first);
    assert!(
        !manager
            .state
            .lock()
            .unwrap()
            .ipv4
            .by_domain
            .contains_key("first")
    );
    assert_eq!(ipv6, v6(20));
    assert_eq!(manager.get_domain(ipv6).unwrap(), "ipv6");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_lookups_keep_both_indexes_consistent() {
    let manager = Arc::new(FakeIpManager::default());
    let mut tasks = Vec::new();
    for index in 0..32 {
        let manager = Arc::clone(&manager);
        tasks.push(tokio::task::spawn_blocking(move || {
            let domain = if index % 2 == 0 {
                "shared.test".to_owned()
            } else {
                format!("domain-{index}.test")
            };
            let ip = manager.get_ip(&domain, RecordType::A).unwrap();
            (domain, ip)
        }));
    }

    let mut shared = None;
    let mut unique = HashMap::new();
    for task in tasks {
        let (domain, ip) = task.await.unwrap();
        if domain == "shared.test" {
            assert!(shared.replace(ip).is_none_or(|existing| existing == ip));
        } else {
            assert!(unique.insert(ip, domain).is_none());
        }
    }
    for (ip, domain) in unique {
        assert_eq!(manager.get_domain(ip).unwrap(), domain);
    }
    assert_eq!(manager.get_domain(shared.unwrap()).unwrap(), "shared.test");
}
