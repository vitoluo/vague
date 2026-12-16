use super::*;
use std::sync::Arc;
use tokio::time::{advance, timeout};

fn test_manager(v4_start: u128, v4_end: u128, v6_start: u128, v6_end: u128) -> FakeIpManager {
    let mut state = State::new();
    state.ipv4 = AddressPool::new(AddressFamily::Ipv4, v4_start, v4_end, None);
    state.ipv6 = AddressPool::new(AddressFamily::Ipv6, v6_start, v6_end, None);
    FakeIpManager::spawn(state)
}

fn v4(value: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(value))
}

fn v6(value: u128) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(value))
}

#[tokio::test]
async fn allocates_normalizes_and_wraps_cursor_across_families() {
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

    let mut ipv6 = AddressPool::ipv6();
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
    ipv6.by_ip.put(
        first,
        Mapping {
            domain: "first-v6".into(),
            expires_at: Instant::now() + LEASE,
        },
    );
    let last = ipv6.next_free_ip().unwrap();
    assert_eq!(last, ipv6.address(ipv6_end - 1));
    ipv6.by_ip.put(
        last,
        Mapping {
            domain: "last-v6".into(),
            expires_at: Instant::now() + LEASE,
        },
    );
    ipv6.remove(first);
    assert_eq!(ipv6.next_free_ip(), Some(first));

    let start = 10_u128;
    let mut wrapped = AddressPool::new(AddressFamily::Ipv4, start, start + 4, Some(start + 1));
    let now = Instant::now();
    for (value, domain) in [(start, "one"), (start + 2, "two")] {
        let ip = v4(value as u32);
        let domain: Arc<str> = domain.into();
        wrapped.by_domain.insert(Arc::clone(&domain), ip);
        wrapped.by_ip.put(
            ip,
            Mapping {
                domain,
                expires_at: now + LEASE,
            },
        );
    }
    wrapped.next = start;
    assert_eq!(wrapped.next_free_ip(), Some(v4((start + 3) as u32)));
    assert_eq!(wrapped.next, start);
}

#[tokio::test(start_paused = true)]
async fn forward_and_reverse_lookups_respect_renewal_and_expiry_thresholds() {
    let manager = FakeIpManager::default();
    let ip = manager.get_ip("lease.test", RecordType::A).unwrap();
    manager
        .state
        .lock()
        .unwrap()
        .ipv4
        .by_ip
        .get_mut(&ip)
        .unwrap()
        .expires_at = Instant::now() + Duration::from_secs(10);
    assert_eq!(manager.get_ip("lease.test", RecordType::A).unwrap(), ip);
    assert_eq!(
        manager
            .state
            .lock()
            .unwrap()
            .ipv4
            .by_ip
            .peek(&ip)
            .unwrap()
            .expires_at,
        Instant::now() + LEASE
    );

    manager
        .state
        .lock()
        .unwrap()
        .ipv4
        .by_ip
        .get_mut(&ip)
        .unwrap()
        .expires_at = Instant::now() + Duration::from_millis(9_999);
    let renewed = manager.get_ip("lease.test", RecordType::A).unwrap();
    assert_ne!(renewed, ip);
    assert!(manager.get_domain(ip).is_err());

    let rev_ip = manager.get_ip("reverse.test", RecordType::A).unwrap();
    manager
        .state
        .lock()
        .unwrap()
        .ipv4
        .by_ip
        .get_mut(&rev_ip)
        .unwrap()
        .expires_at = Instant::now() + Duration::from_secs(1);
    assert_eq!(manager.get_domain(rev_ip).unwrap(), "reverse.test");
    assert_eq!(
        manager
            .state
            .lock()
            .unwrap()
            .ipv4
            .by_ip
            .peek(&rev_ip)
            .unwrap()
            .expires_at,
        Instant::now() + LEASE
    );

    manager
        .state
        .lock()
        .unwrap()
        .ipv4
        .by_ip
        .get_mut(&rev_ip)
        .unwrap()
        .expires_at = Instant::now();
    assert!(manager.get_domain(rev_ip).is_err());
    assert!(
        !manager
            .state
            .lock()
            .unwrap()
            .ipv4
            .by_domain
            .contains_key("reverse.test")
    );
    assert!(manager.get_domain(v4(0x01020304)).is_err());
}

#[tokio::test(start_paused = true)]
async fn periodic_cleanup_removes_expired_mappings_from_creation_and_stops_on_drop() {
    let manager = FakeIpManager::default();
    let expired = manager.get_ip("expired.test", RecordType::A).unwrap();
    let active = manager.get_ip("active.test", RecordType::A).unwrap();
    let expired_v6 = manager.get_ip("expired-v6.test", RecordType::Aaaa).unwrap();
    let active_v6 = manager.get_ip("active-v6.test", RecordType::Aaaa).unwrap();
    {
        let mut state = manager.state.lock().unwrap();
        state.ipv4.by_ip.get_mut(&expired).unwrap().expires_at =
            Instant::now() + Duration::from_secs(30);
        state.ipv4.by_ip.get_mut(&active).unwrap().expires_at =
            Instant::now() + Duration::from_secs(65);
        state.ipv6.by_ip.get_mut(&expired_v6).unwrap().expires_at =
            Instant::now() + Duration::from_secs(30);
        state.ipv6.by_ip.get_mut(&active_v6).unwrap().expires_at =
            Instant::now() + Duration::from_secs(65);
    }

    advance(Duration::from_secs(59)).await;
    tokio::task::yield_now().await;
    assert!(manager.state.lock().unwrap().ipv4.by_ip.contains(&expired));

    advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    {
        let state = manager.state.lock().unwrap();
        assert!(!state.ipv4.by_ip.contains(&expired));
        assert!(!state.ipv4.by_domain.contains_key("expired.test"));
        assert!(state.ipv4.by_ip.contains(&active));
        assert!(!state.ipv6.by_ip.contains(&expired_v6));
        assert!(state.ipv6.by_ip.contains(&active_v6));
    }

    let weak_state = Arc::downgrade(&manager.state);
    let cleanup_task = manager.cleanup_task.abort_handle();
    drop(manager);
    tokio::task::yield_now().await;
    assert!(cleanup_task.is_finished());
    assert!(weak_state.upgrade().is_none());
}

#[tokio::test(start_paused = true)]
async fn allocation_reuses_expired_entries_before_eviction() {
    let manager = test_manager(1, 3, 1, 2);
    let first = manager.get_ip("first", RecordType::A).unwrap();
    let second = manager.get_ip("second", RecordType::A).unwrap();
    manager
        .state
        .lock()
        .unwrap()
        .ipv4
        .by_ip
        .get_mut(&first)
        .unwrap()
        .expires_at = Instant::now();
    let third = manager.get_ip("third", RecordType::A).unwrap();
    assert_eq!(third, first);
    assert_eq!(manager.get_domain(second).unwrap(), "second");
    assert_eq!(manager.get_domain(third).unwrap(), "third");

    let single = test_manager(1, 2, 1, 2);
    let one = single.get_ip("first", RecordType::A).unwrap();
    single
        .state
        .lock()
        .unwrap()
        .ipv4
        .by_ip
        .get_mut(&one)
        .unwrap()
        .expires_at = Instant::now();
    assert_eq!(single.get_ip("second", RecordType::A).unwrap(), one);
    assert_eq!(single.get_domain(one).unwrap(), "second");
}

#[tokio::test(start_paused = true)]
async fn full_pool_evicts_lru_without_removing_nearly_expired_entries() {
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

    manager
        .state
        .lock()
        .unwrap()
        .ipv4
        .by_ip
        .get_mut(&first)
        .unwrap()
        .expires_at = Instant::now() + Duration::from_secs(9);
    let fourth = manager.get_ip("fourth", RecordType::A).unwrap();
    assert_eq!(fourth, third);
    assert!(manager.state.lock().unwrap().ipv4.by_ip.contains(&first));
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

#[tokio::test(start_paused = true)]
async fn cleanup_stops_gracefully_when_state_lock_is_poisoned() {
    let mut manager = FakeIpManager::default();
    let poisoned = Arc::clone(&manager.state);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let _state = poisoned.lock().unwrap();
        panic!("为清理任务测试主动中毒Fake-IP状态锁");
    }));

    advance(CLEANUP_INTERVAL).await;
    let result = timeout(Duration::from_secs(2), &mut manager.cleanup_task)
        .await
        .unwrap();
    assert!(result.is_ok());
}
