use super::*;
use dnsbox::{Message, Opcode, Rtype, WireReader};
use std::net::Ipv4Addr;

pub(crate) fn validate_response(
    wire: &[u8],
    qname: &str,
    qtype: u16,
    reject_truncated: bool,
) -> Result<()> {
    let message = Message::parse_validated(wire)?;
    validate_parsed_response(&message, qname, qtype, reject_truncated)
}

pub(crate) fn output_response(
    wire: &[u8],
    qname: &str,
    qtype: u16,
    cached_for: Duration,
    fake_ips: &FakeIpManager,
) -> Result<Vec<u8>> {
    let message = Message::parse_validated(wire)?;
    build_response_from_message(&message, qname, qtype, cached_for, Some(fake_ips), None)
}

struct TestRecord {
    name: String,
    rtype: u16,
    ttl: u32,
    data: String,
}

struct TestResponse {
    qname: String,
    qtype: u16,
    status: u16,
    answer: Vec<TestRecord>,
    authority: Vec<TestRecord>,
    additional: Vec<TestRecord>,
    authenticated: bool,
}

fn record(name: &str, rtype: u16, ttl: u32, data: &str) -> TestRecord {
    TestRecord {
        name: name.to_owned(),
        rtype,
        ttl,
        data: data.to_owned(),
    }
}

fn response_value(
    qname: &str,
    qtype: u16,
    status: u16,
    answer: Vec<TestRecord>,
    authority: Vec<TestRecord>,
    additional: Vec<TestRecord>,
    authenticated: bool,
) -> TestResponse {
    TestResponse {
        qname: qname.to_owned(),
        qtype,
        status,
        answer,
        authority,
        additional,
        authenticated,
    }
}

fn wire(value: TestResponse, qname: &str, qtype: u16) -> Vec<u8> {
    let name = NameBuf::from_str(qname).unwrap();
    let mut builder = MessageBuilder::new_vec();
    builder.set_flags(
        Flags::default()
            .with_qr(true)
            .with_aa(true)
            .with_ad(value.authenticated),
    );
    builder.set_rcode(Rcode::new(value.status));
    builder
        .push_question(&name, Rtype::new(qtype), Class::IN)
        .unwrap();

    for (section, records) in [
        (Section::Answer, value.answer),
        (Section::Authority, value.authority),
        (Section::Additional, value.additional),
    ] {
        for record in records {
            let owner = NameBuf::from_str(&record.name).unwrap();
            let rtype = Rtype::new(record.rtype);
            let data_wire = RData::text_to_wire(rtype, Class::IN, &record.data).unwrap();
            let data = RData::parse(rtype, Class::IN, WireReader::new(&data_wire)).unwrap();
            builder
                .push_record(section, &owner, Class::IN, record.ttl, &data)
                .unwrap();
        }
    }

    assert_eq!(value.qname, qname);
    assert_eq!(value.qtype, qtype);
    builder.finish()
}

#[test]
fn normalizes_ascii_names_and_rejects_invalid_names() {
    assert_eq!(normalize_qname("ExAmPle.COM").unwrap(), "example.com.");
    assert_eq!(normalize_qname("EXAMPLE.com.").unwrap(), "example.com.");
    assert_eq!(normalize_qname(".").unwrap(), ".");
    assert!(normalize_qname("example..com").is_err());
    assert!(normalize_qname("münchen.example").is_err());
}

#[test]
fn rejects_non_query_opcode_even_when_the_question_matches() {
    let mut wire = wire(
        response_value("example.com.", 1, 0, vec![], vec![], vec![], false),
        "example.com.",
        1,
    );
    validate_response(&wire, "example.com", 1, false).unwrap();
    wire[2] = (wire[2] & 0x87) | (5 << 3);
    let message = Message::parse_validated(&wire).unwrap();
    assert_eq!(message.flags().opcode(), Opcode::UPDATE);
    assert!(validate_response(&wire, "example.com", 1, false).is_err());
}

#[test]
fn local_svcb_and_https_responses_are_nodata_with_one_question() {
    for qtype in [64, 65] {
        let wire = local_nodata("Example.com", qtype).unwrap();
        let message = Message::parse_validated(&wire).unwrap();
        assert!(message.flags().qr());
        assert_eq!(message.flags().rcode(), Rcode::NOERROR);
        let question = message.questions().next().unwrap().unwrap();
        assert_eq!(question.qtype().get(), qtype);
        assert_eq!(question.name().to_string(), "example.com.");
        assert_eq!(message.answers().count(), 0);
        assert!(!message.flags().ad());
    }
}

#[tokio::test(start_paused = true)]
async fn a_answer_uses_query_name_mapping_and_fake_ttl_without_mutating_real_wire() {
    let qname = "Example.com.";
    let real = wire(
        response_value(
            qname,
            1,
            0,
            vec![
                record(qname, 1, 180, "192.0.2.24"),
                record(
                    qname,
                    46,
                    170,
                    "A 8 2 300 20271201000000 20261101000000 1 example.com. AQ==",
                ),
                record(
                    qname,
                    46,
                    160,
                    "AAAA 8 2 300 20271201000000 20261101000000 1 example.com. AQ==",
                ),
            ],
            vec![],
            vec![],
            true,
        ),
        qname,
        1,
    );
    let original = real.clone();
    let fake_ips = FakeIpManager::default();
    let expected = match fake_ips.get_ip(qname, RecordType::A).unwrap() {
        IpAddr::V4(address) => address,
        IpAddr::V6(_) => unreachable!(),
    };

    let output = output_response(&real, qname, 1, Duration::from_secs(30), &fake_ips).unwrap();
    let message = Message::parse_validated(&output).unwrap();
    assert!(!message.flags().ad());
    let answers = message
        .answers()
        .collect::<std::result::Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(answers.len(), 2);
    let answer = answers[0];
    assert_eq!(answer.ttl(), FAKE_TTL);
    assert!(matches!(answer.data().unwrap(), RData::A(value) if value.addr == expected));
    assert!(matches!(
        answers[1].data().unwrap(),
        RData::Rrsig(signature) if signature.type_covered == Rtype::AAAA
    ));

    assert_eq!(real, original);
    let source = Message::parse_validated(&real).unwrap();
    let source_answer = source.answers().next().unwrap().unwrap();
    assert_eq!(source_answer.ttl(), 180);
    assert!(
        matches!(source_answer.data().unwrap(), RData::A(value) if value.addr == Ipv4Addr::new(192, 0, 2, 24))
    );
}

#[tokio::test(start_paused = true)]
async fn aaaa_answer_keeps_fake_ttl_after_cache_age() {
    let qname = "ipv6.example.";
    let real = wire(
        response_value(
            qname,
            28,
            0,
            vec![record(qname, 28, 150, "2001:db8::24")],
            vec![],
            vec![],
            false,
        ),
        qname,
        28,
    );
    let fake_ips = FakeIpManager::default();
    let expected = match fake_ips.get_ip(qname, RecordType::Aaaa).unwrap() {
        IpAddr::V6(address) => address,
        IpAddr::V4(_) => unreachable!(),
    };

    let output = output_response(&real, qname, 28, Duration::from_secs(120), &fake_ips).unwrap();
    let message = Message::parse_validated(&output).unwrap();
    let answer = message.answers().next().unwrap().unwrap();
    assert_eq!(answer.ttl(), FAKE_TTL);
    assert!(matches!(answer.data().unwrap(), RData::Aaaa(value) if value.addr == expected));
}

#[tokio::test(start_paused = true)]
async fn negative_responses_keep_dnssec_and_do_not_allocate_fake_ips() {
    for (qname, status, expected_rcode) in [
        ("missing.example.", 3, Rcode::NXDOMAIN),
        ("nodata.example.", 0, Rcode::NOERROR),
        ("failure.example.", 2, Rcode::SERVFAIL),
    ] {
        let fake_ips = FakeIpManager::default();
        let _ = fake_ips.get_ip("occupied.example.", RecordType::A).unwrap();
        let real = wire(
            response_value(qname, 1, status, vec![], vec![], vec![], true),
            qname,
            1,
        );
        let output = output_response(&real, qname, 1, Duration::ZERO, &fake_ips).unwrap();
        let message = Message::parse_validated(&output).unwrap();
        assert!(message.flags().ad());
        assert_eq!(message.flags().rcode(), expected_rcode);
        assert_eq!(message.answers().count(), 0);
        assert_eq!(
            fake_ips.get_ip(qname, RecordType::A).unwrap(),
            IpAddr::V4(Ipv4Addr::new(198, 18, 0, 11))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn cached_unmodified_records_decrement_ttl_with_ceil_and_saturate() {
    let qname = "example.com.";
    let real = wire(
        response_value(
            qname,
            65,
            0,
            vec![record(qname, 65, 100, "1 backend.example. alpn=\"h2\"")],
            vec![],
            vec![record("other.example.", 1, 1, "192.0.2.9")],
            false,
        ),
        qname,
        65,
    );
    let fake_ips = FakeIpManager::default();
    let output =
        output_response(&real, qname, 65, Duration::from_millis(1_001), &fake_ips).unwrap();
    let message = Message::parse_validated(&output).unwrap();
    assert_eq!(message.answers().next().unwrap().unwrap().ttl(), 98);
    assert_eq!(
        message.additional().next().unwrap().unwrap().ttl(),
        0,
        "TTL reaches zero without underflow"
    );
    assert_eq!(
        Message::parse_validated(&real)
            .unwrap()
            .additional()
            .next()
            .unwrap()
            .unwrap()
            .ttl(),
        1
    );
}

#[test]
fn empty_question_error_response_is_allowed_but_empty_noerror_is_rejected() {
    let qname = "lb._dns-sd._udp.0.2.0.10.in-addr.arpa.";
    let name = NameBuf::from_str(qname).unwrap();
    let mut request_builder = MessageBuilder::new_vec();
    request_builder.set_id(0x1234);
    request_builder.set_flags(Flags::default().with_rd(true));
    request_builder
        .push_question(&name, Rtype::PTR, Class::IN)
        .unwrap();
    let request_wire = request_builder.finish();

    let build_empty_response = |rcode| {
        let mut builder = MessageBuilder::new_vec();
        builder.set_id(0x1234);
        builder.set_flags(Flags::default().with_qr(true).with_rd(true));
        builder.set_rcode(rcode);
        let root = NameBuf::from_str(".").unwrap();
        let data_wire = RData::text_to_wire(
            Rtype::SOA,
            Class::IN,
            "www.dnspod.cn. admin.dnspod.cn. 2022052502 1800 900 604800 86400",
        )
        .unwrap();
        let data = RData::parse(Rtype::SOA, Class::IN, WireReader::new(&data_wire)).unwrap();
        builder
            .push_record(Section::Authority, &root, Class::IN, 86400, &data)
            .unwrap();
        builder.finish()
    };

    let nxdomain_wire = build_empty_response(Rcode::NXDOMAIN);
    validate_wire_response(&nxdomain_wire, &request_wire, true).unwrap();
    validate_response(&nxdomain_wire, qname, 12, true).unwrap();

    let noerror_wire = build_empty_response(Rcode::NOERROR);
    assert!(validate_wire_response(&noerror_wire, &request_wire, true).is_err());
    assert!(validate_response(&noerror_wire, qname, 12, true).is_err());
}
