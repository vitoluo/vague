use std::{
    fs,
    net::{IpAddr, Ipv4Addr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::anyhow;

use super::RoutingPaths;
use crate::routing::{
    InboundKind, RouteRequest,
    process_exclusion::FlowProtocol,
    resolver::{DomainResolver, IpFamily, ResolveFuture},
};

pub(super) fn temp_data_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "vague_engine_test_{tag}_{}_{nanos}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("ruleset")).unwrap();
    fs::create_dir_all(dir.join("runtime")).unwrap();
    dir
}

fn push_varint(buf: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            buf.push(byte);
            break;
        }
        buf.push(byte | 0x80);
    }
}

fn push_tag(buf: &mut Vec<u8>, field: u32, wire_type: u8) {
    push_varint(buf, (u64::from(field) << 3) | u64::from(wire_type));
}

pub(super) fn push_bytes(buf: &mut Vec<u8>, field: u32, payload: &[u8]) {
    push_tag(buf, field, 2);
    push_varint(buf, payload.len() as u64);
    buf.extend_from_slice(payload);
}

pub(super) fn encode_domain(kind: u64, val: &str) -> Vec<u8> {
    let mut d = Vec::new();
    push_tag(&mut d, 1, 0);
    push_varint(&mut d, kind);
    push_bytes(&mut d, 2, val.as_bytes());
    d
}

pub(super) fn encode_geosite(code: &str, domains: Vec<Vec<u8>>) -> Vec<u8> {
    let mut e = Vec::new();
    push_bytes(&mut e, 1, code.as_bytes());
    for d in domains {
        push_bytes(&mut e, 2, &d);
    }
    e
}

pub(super) fn encode_geoip(code: &str, cidrs: &[([u8; 4], u64)]) -> Vec<u8> {
    let mut gip_entry = Vec::new();
    push_bytes(&mut gip_entry, 1, code.as_bytes());
    for (octets, prefix) in cidrs {
        let mut cidr = Vec::new();
        push_bytes(&mut cidr, 1, octets);
        push_tag(&mut cidr, 2, 0);
        push_varint(&mut cidr, *prefix);
        push_bytes(&mut gip_entry, 2, &cidr);
    }
    gip_entry
}

pub(super) fn write_test_geodata(paths: &RoutingPaths) {
    let mut gs_list = Vec::new();
    push_bytes(
        &mut gs_list,
        1,
        &encode_geosite("GOOGLE", vec![encode_domain(2, "google.com")]),
    );
    push_bytes(
        &mut gs_list,
        1,
        &encode_geosite("CN", vec![encode_domain(2, "cn.example")]),
    );
    fs::write(&paths.geosite_dat, gs_list).unwrap();

    let mut gip_list = Vec::new();
    push_bytes(&mut gip_list, 1, &encode_geoip("CN", &[([223, 5, 5, 0], 24)]));
    fs::write(&paths.geoip_dat, gip_list).unwrap();
}

pub(super) struct MapResolver {
    pub calls: Arc<AtomicUsize>,
    pub map: Vec<(&'static str, Result<Vec<IpAddr>, &'static str>)>,
}

impl DomainResolver for MapResolver {
    fn resolve(&self, domain: &str, family_hint: Option<IpFamily>) -> ResolveFuture {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let entry = self
            .map
            .iter()
            .find(|(d, _)| d.eq_ignore_ascii_case(domain))
            .map(|(_, r)| r.clone());
        Box::pin(async move {
            match entry {
                Some(Ok(ips)) => Ok(ips
                    .into_iter()
                    .filter(|ip| {
                        matches!(
                            (family_hint, ip),
                            (Some(IpFamily::V4), IpAddr::V4(_))
                                | (Some(IpFamily::V6), IpAddr::V6(_))
                                | (None, _)
                        )
                    })
                    .collect()),
                Some(Err(msg)) => Err(anyhow!("{msg}")),
                None => Ok(Vec::new()),
            }
        })
    }
}

pub(super) fn base_request(inbound: InboundKind) -> RouteRequest<'static> {
    RouteRequest {
        inbound,
        protocol: FlowProtocol::Tcp,
        domain: None,
        dst_ip: None,
        dst_port: 443,
        ip_family_hint: None,
        process_name: None,
        process_path: None,
        udp_payload: None,
    }
}

pub(super) fn sample_quic_v1_initial() -> Vec<u8> {
    let mut packet = vec![0xC0, 0x00, 0x00, 0x00, 0x01, 0x08];
    packet.extend_from_slice(&[0x11; 8]);
    packet.push(0x04);
    packet.extend_from_slice(&[0x22; 4]);
    packet.push(0x00);
    packet.push(0x10);
    packet.extend_from_slice(&[0xaa; 16]);
    packet
}

pub(super) fn sample_dns_query() -> Vec<u8> {
    vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, b'e', b'x',
        b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01,
    ]
}

pub(super) fn sample_v4_ip(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}
