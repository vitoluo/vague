use super::*;
use dnsbox::{
    Class, Flags, MessageBuilder, Name, NameBuf, Rcode, Rtype, Section,
    edns::Opt,
    rdata::{A, Tsig, TsigRcode},
};
use std::str::FromStr;

fn dns_wire(
    answer_ttl: Option<u32>,
    authority_ttl: Option<u32>,
    additional_ttl: Option<u32>,
) -> Vec<u8> {
    let owner = NameBuf::from_str("example.com.").unwrap();
    let mut builder = MessageBuilder::new_vec();
    builder.set_flags(Flags::default().with_qr(true));
    builder.push_question(&owner, Rtype::A, Class::IN).unwrap();
    for (section, ttl, address) in [
        (Section::Answer, answer_ttl, "192.0.2.1"),
        (Section::Authority, authority_ttl, "192.0.2.2"),
        (Section::Additional, additional_ttl, "192.0.2.3"),
    ] {
        if let Some(ttl) = ttl {
            builder
                .push_record(
                    section,
                    &owner,
                    Class::IN,
                    ttl,
                    &A::new(address.parse().unwrap()),
                )
                .unwrap();
        }
    }
    builder.finish()
}

#[test]
fn response_ttl_uses_all_real_sections_and_caps_the_cache_lifetime() {
    let wire = dns_wire(Some(300), Some(45), Some(12));
    assert_eq!(
        response_ttl_from_message(&Message::parse_validated(&wire).unwrap()),
        Some(Duration::from_secs(12))
    );

    let capped = dns_wire(Some(100_000), None, None);
    assert_eq!(
        response_ttl_from_message(&Message::parse_validated(&capped).unwrap()),
        Some(MAX_TTL)
    );
    assert_eq!(
        response_ttl_from_message(&Message::parse_validated(&dns_wire(Some(0), None, None)).unwrap()),
        None
    );
    assert_eq!(
        response_ttl_from_message(&Message::parse_validated(&dns_wire(None, None, None)).unwrap()),
        None
    );
}

#[test]
fn opt_and_tsig_ttls_do_not_disable_caching_of_real_records() {
    let mut builder = MessageBuilder::new_vec();
    builder.set_rcode(Rcode::NOERROR);
    let owner = NameBuf::from_str("example.com.").unwrap();
    builder.push_question(&owner, Rtype::A, Class::IN).unwrap();
    builder
        .push_record(
            Section::Answer,
            &owner,
            Class::IN,
            73,
            &A::new("192.0.2.1".parse().unwrap()),
        )
        .unwrap();
    builder
        .push_additional(Name::ROOT, Class::new(1232), 0, &Opt::EMPTY)
        .unwrap();
    let tsig_owner = NameBuf::from_str("key.example.").unwrap();
    let tsig = Tsig {
        algorithm: Name::ROOT,
        time_signed: 0,
        fudge: 0,
        mac: &[],
        original_id: 0,
        error: TsigRcode::NOERROR,
        other: &[],
    };
    builder
        .push_record(Section::Additional, &tsig_owner, Class::ANY, 0, &tsig)
        .unwrap();

    let wire = builder.finish();
    assert_eq!(
        response_ttl_from_message(&Message::parse_validated(&wire).unwrap()),
        Some(Duration::from_secs(73))
    );
}

#[test]
fn cache_expires_entries_and_evicts_the_least_recently_used_at_capacity() {
    let cache = DnsCache::new();
    let now = Instant::now();
    let first = CacheKey {
        qname: "first.example.".to_owned(),
        qtype: 1,
    };
    cache.insert(first.clone(), vec![1], now, Duration::from_secs(5));
    assert_eq!(cache.get(&first, now).unwrap().1, Duration::ZERO);
    assert!(cache.get(&first, now + Duration::from_secs(5)).is_none());

    for index in 0..=CAPACITY {
        cache.insert(
            CacheKey {
                qname: format!("{index}.example."),
                qtype: 1,
            },
            vec![index as u8],
            now,
            Duration::from_secs(60),
        );
    }
    assert!(
        cache
            .get(
                &CacheKey {
                    qname: "0.example.".to_owned(),
                    qtype: 1,
                },
                now,
            )
            .is_none()
    );
    assert!(
        cache
            .get(
                &CacheKey {
                    qname: format!("{CAPACITY}.example."),
                    qtype: 1,
                },
                now,
            )
            .is_some()
    );
}

#[test]
fn cache_removes_expired_entries_before_capacity_eviction() {
    let cache = DnsCache::new();
    let now = Instant::now();
    let expired = CacheKey {
        qname: "expired.example.".to_owned(),
        qtype: 1,
    };
    cache.insert(expired.clone(), vec![0], now, Duration::from_secs(1));
    assert!(cache.get(&expired, now).is_some());

    for index in 1..CAPACITY {
        cache.insert(
            CacheKey {
                qname: format!("{index}.example."),
                qtype: 1,
            },
            vec![index as u8],
            now,
            Duration::from_secs(60),
        );
    }

    let inserted = CacheKey {
        qname: "inserted.example.".to_owned(),
        qtype: 1,
    };
    cache.insert(
        inserted.clone(),
        vec![1],
        now + Duration::from_secs(2),
        Duration::from_secs(60),
    );

    assert_eq!(cache.state.lock().unwrap().entries.len(), CAPACITY);
    assert!(!cache.state.lock().unwrap().entries.contains(&expired));
    assert!(
        cache
            .get(
                &CacheKey {
                    qname: "1.example.".to_owned(),
                    qtype: 1,
                },
                now + Duration::from_secs(2),
            )
            .is_some()
    );
    assert!(cache.get(&inserted, now + Duration::from_secs(2)).is_some());
}
