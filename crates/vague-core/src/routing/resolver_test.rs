use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::bail;
use dnsbox::{
    Class as WireClass, Flags, MessageBuilder, NameBuf, Rcode, Rtype, Section,
    rdata::{A, Aaaa},
};

use super::*;
use crate::dns::{FakeIpManager, query::tests::resolver_with_backend, upstream::QueryFuture};

fn build_dns_reply(
    qname: &str,
    qtype: u16,
    rcode: Rcode,
    v4: &[Ipv4Addr],
    v6: &[Ipv6Addr],
) -> Vec<u8> {
    let owner = NameBuf::from_str(qname).unwrap();
    let mut builder = MessageBuilder::new_vec();
    let flags = Flags::default()
        .with_qr(true)
        .with_rd(true)
        .with_ra(true)
        .with_rcode(rcode);
    builder.set_flags(flags);
    builder
        .push_question(&owner, Rtype::new(qtype), WireClass::IN)
        .unwrap();
    if qtype == 1 {
        for addr in v4 {
            builder
                .push_record(Section::Answer, &owner, WireClass::IN, 60, &A::new(*addr))
                .unwrap();
        }
    }
    if qtype == 28 {
        for addr in v6 {
            builder
                .push_record(
                    Section::Answer,
                    &owner,
                    WireClass::IN,
                    60,
                    &Aaaa::new(*addr),
                )
                .unwrap();
        }
    }
    builder.finish()
}

#[tokio::test]
async fn family_hint_queries_only_requested_record_type() {
    let a_calls = Arc::new(AtomicUsize::new(0));
    let aaaa_calls = Arc::new(AtomicUsize::new(0));
    let a_counter = Arc::clone(&a_calls);
    let aaaa_counter = Arc::clone(&aaaa_calls);

    let dns = Arc::new(resolver_with_backend(
        Arc::new(FakeIpManager::default()),
        move |qname, qtype| {
            let a_counter = Arc::clone(&a_counter);
            let aaaa_counter = Arc::clone(&aaaa_counter);
            Box::pin(async move {
                match qtype {
                    1 => {
                        a_counter.fetch_add(1, Ordering::SeqCst);
                        Ok((
                            "1.1.1.1:53".parse().unwrap(),
                            build_dns_reply(
                                &qname,
                                qtype,
                                Rcode::NOERROR,
                                &[Ipv4Addr::new(1, 1, 1, 1)],
                                &[],
                            ),
                        ))
                    }
                    28 => {
                        aaaa_counter.fetch_add(1, Ordering::SeqCst);
                        Ok((
                            "1.1.1.1:53".parse().unwrap(),
                            build_dns_reply(
                                &qname,
                                qtype,
                                Rcode::NOERROR,
                                &[],
                                &["2606:4700:4700::1111".parse().unwrap()],
                            ),
                        ))
                    }
                    _ => bail!("不支持的查询类型"),
                }
            }) as QueryFuture
        },
    ));
    let resolver = CoreDnsDomainResolver::new(dns);

    let v4 = resolver
        .resolve("only-v4.example", Some(IpFamily::V4))
        .await
        .unwrap();
    assert_eq!(v4, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert_eq!(a_calls.load(Ordering::SeqCst), 1);
    assert_eq!(aaaa_calls.load(Ordering::SeqCst), 0);

    let v6 = resolver
        .resolve("only-v6.example", Some(IpFamily::V6))
        .await
        .unwrap();
    assert_eq!(
        v6,
        vec![IpAddr::V6("2606:4700:4700::1111".parse().unwrap())]
    );
    assert_eq!(a_calls.load(Ordering::SeqCst), 1);
    assert_eq!(aaaa_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn dual_stack_merges_and_dedups_and_tolerates_single_family_failure() {
    let ip_runtime = Arc::new(crate::routing::IpRuntimeState::with_initial(
        true,
        true,
        OutboundPriority::PreferIpv4,
    ));
    let dns = Arc::new(
        resolver_with_backend(Arc::new(FakeIpManager::default()), move |qname, qtype| {
            Box::pin(async move {
                if qname.starts_with("v4only.") && qtype == 28 {
                    bail!("AAAA 上游失败");
                }
                if qname.starts_with("bothfail.") {
                    bail!("上游不可达");
                }
                Ok((
                    "1.1.1.1:53".parse().unwrap(),
                    build_dns_reply(
                        &qname,
                        qtype,
                        Rcode::NOERROR,
                        &[
                            Ipv4Addr::new(93, 184, 216, 34),
                            Ipv4Addr::new(93, 184, 216, 34),
                        ],
                        &["2001:db8::1".parse().unwrap()],
                    ),
                ))
            }) as QueryFuture
        })
        .with_ip_runtime(Arc::clone(&ip_runtime)),
    );
    let resolver = CoreDnsDomainResolver::new(dns);

    let both = resolver.resolve("dual.example", None).await.unwrap();
    assert_eq!(
        both,
        vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V6("2001:db8::1".parse().unwrap()),
        ]
    );

    ip_runtime.set_outbound_priority(OutboundPriority::PreferIpv6);
    let both_v6_first = resolver.resolve("dual-v6.example", None).await.unwrap();
    assert_eq!(
        both_v6_first,
        vec![
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        ]
    );

    let partial = resolver.resolve("v4only.example", None).await.unwrap();
    assert_eq!(partial, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);

    assert!(resolver.resolve("bothfail.example", None).await.is_err());
}

#[tokio::test]
async fn filters_fake_ip_pool_addresses_and_rejects_non_noerror() {
    let ip_runtime = Arc::new(crate::routing::IpRuntimeState::with_initial(
        true,
        true,
        OutboundPriority::PreferIpv4,
    ));
    let dns = Arc::new(
        resolver_with_backend(Arc::new(FakeIpManager::default()), move |qname, qtype| {
            Box::pin(async move {
                if qname.starts_with("nx.") {
                    return Ok((
                        "1.1.1.1:53".parse().unwrap(),
                        build_dns_reply(&qname, qtype, Rcode::NXDOMAIN, &[], &[]),
                    ));
                }
                Ok((
                    "1.1.1.1:53".parse().unwrap(),
                    build_dns_reply(
                        &qname,
                        qtype,
                        Rcode::NOERROR,
                        &[
                            Ipv4Addr::new(198, 18, 0, 10),
                            Ipv4Addr::new(198, 19, 255, 254),
                            Ipv4Addr::new(8, 8, 8, 8),
                        ],
                        &[
                            "2001:2::a".parse().unwrap(),
                            "2001:4860:4860::8888".parse().unwrap(),
                        ],
                    ),
                ))
            }) as QueryFuture
        })
        .with_ip_runtime(ip_runtime),
    );
    let resolver = CoreDnsDomainResolver::new(dns);

    let filtered = resolver.resolve("mixed.example", None).await.unwrap();
    assert_eq!(
        filtered,
        vec![
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
        ]
    );

    assert!(
        resolver
            .resolve("nx.example", Some(IpFamily::V4))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn without_ipv6_outbound_default_resolve_skips_aaaa() {
    let aaaa_calls = Arc::new(AtomicUsize::new(0));
    let aaaa_counter = Arc::clone(&aaaa_calls);
    let dns = Arc::new(
        resolver_with_backend(Arc::new(FakeIpManager::default()), move |qname, qtype| {
            let aaaa_counter = Arc::clone(&aaaa_counter);
            Box::pin(async move {
                if qtype == 28 {
                    aaaa_counter.fetch_add(1, Ordering::SeqCst);
                }
                Ok((
                    "1.1.1.1:53".parse().unwrap(),
                    build_dns_reply(
                        &qname,
                        qtype,
                        Rcode::NOERROR,
                        &[Ipv4Addr::new(1, 1, 1, 1)],
                        &[],
                    ),
                ))
            }) as QueryFuture
        })
        .with_ip_runtime(Arc::new(crate::routing::IpRuntimeState::new(true))),
    );
    let resolver = CoreDnsDomainResolver::new(dns);
    let resolved = resolver.resolve("v4-only.example", None).await.unwrap();
    assert_eq!(resolved, vec![IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))]);
    assert_eq!(aaaa_calls.load(Ordering::SeqCst), 0);
}
