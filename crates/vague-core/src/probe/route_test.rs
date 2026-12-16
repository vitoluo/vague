use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use arc_swap::ArcSwapOption;

use super::*;
use crate::SsProxyConfig;

#[test]
fn temp_probe_route_table_normalizes_domain_and_ip_targets() {
    let table = TempProbeRouteTable::new();
    let domain = ProbeTarget::Domain("Example.COM.".to_owned());
    assert!(!table.insert(domain.clone()));

    assert!(table.set_probe_group(Some(" __vague_probe__ ".to_owned())));
    assert!(!table.set_probe_group(Some("__vague_probe__".to_owned())));
    assert_eq!(table.probe_group().as_deref(), Some("__vague_probe__"));

    assert!(table.insert(domain));
    assert!(!table.insert(ProbeTarget::Domain("example.com".to_owned())));
    let mapped_v6: IpAddr = "::ffff:192.0.2.9".parse().unwrap();
    assert!(table.insert(ProbeTarget::Ip(mapped_v6)));

    assert_eq!(
        table.match_request(Some("  EXAMPLE.COM. "), None),
        Some((
            ProbeTarget::Domain("example.com".to_owned()),
            "__vague_probe__".to_owned()
        ))
    );
    let canonical_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
    assert_eq!(
        table.match_request(Some("::ffff:192.0.2.9"), None),
        Some((ProbeTarget::Ip(canonical_v4), "__vague_probe__".to_owned()))
    );
    assert_eq!(
        table.match_request(None, Some(mapped_v6)),
        Some((ProbeTarget::Ip(canonical_v4), "__vague_probe__".to_owned()))
    );
    assert_eq!(table.match_request(Some("other.example"), Some(mapped_v6)), None);
}

#[test]
fn temp_probe_route_table_enforces_ss_credentials_and_clears_on_none() {
    let table = TempProbeRouteTable::new();
    assert!(table.set_probe_group(Some("__vague_probe__".to_owned())));
    assert!(table.insert(ProbeTarget::Domain("example.com".to_owned())));

    let ss_holder = Arc::new(ArcSwapOption::empty());
    table.attach_ss_outbound(Arc::clone(&ss_holder));
    assert_eq!(table.match_request(Some("example.com"), None), None);

    let endpoint: SocketAddr = "127.0.0.1:18388".parse().unwrap();
    let server_psk = "EREREREREREREREREREREQ==";
    let user_psk = "AAAAAAAAAAAAAAAAAAAAAA==";
    let old_ss = SsOutbound::new(SsProxyConfig::with_user_psks(
        endpoint,
        server_psk,
        [("OtherGroup".to_owned(), user_psk.to_owned())],
    ))
    .unwrap();
    ss_holder.store(Some(Arc::new(old_ss)));
    assert_eq!(table.match_request(Some("example.com"), None), None);

    let ready_ss = SsOutbound::new(SsProxyConfig::with_user_psks(
        endpoint,
        server_psk,
        [("__vague_probe__".to_owned(), user_psk.to_owned())],
    ))
    .unwrap();
    ss_holder.store(Some(Arc::new(ready_ss)));
    assert_eq!(
        table.match_request(Some("example.com"), None),
        Some((
            ProbeTarget::Domain("example.com".to_owned()),
            "__vague_probe__".to_owned()
        ))
    );

    assert!(table.set_probe_group(None));
    assert!(!table.contains(&ProbeTarget::Domain("example.com".to_owned())));
}
