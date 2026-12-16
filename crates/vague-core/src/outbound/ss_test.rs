use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use shadowsocks::relay::Address;

use super::*;
use crate::SsProxyConfig;

fn test_multi_user_config() -> SsProxyConfig {
    SsProxyConfig::with_user_psks(
        SocketAddr::from(([127, 0, 0, 1], 18388)),
        "EREREREREREREREREREREQ==",
        [
            ("GLOBAL".to_owned(), "FREREREREREREREREREREQ==".to_owned()),
            ("GroupA".to_owned(), "FhEREREREREREREREREREQ==".to_owned()),
        ],
    )
}

#[test]
fn caches_multi_user_server_configs_and_rejects_unknown_targets_without_global_fallback() {
    let outbound = SsOutbound::new(test_multi_user_config()).unwrap();

    let global_first = outbound.server_config_for_target("GLOBAL").unwrap();
    let global_second = outbound.server_config_for_target("GLOBAL").unwrap();
    assert!(Arc::ptr_eq(&global_first, &global_second));
    assert_eq!(global_first.identity_keys().len(), 1);

    let group_a = outbound.server_config_for_target("GroupA").unwrap();
    assert!(!Arc::ptr_eq(&global_first, &group_a));
    assert_eq!(group_a.identity_keys().len(), 1);
    assert_ne!(global_first.key(), group_a.key());

    let missing = outbound
        .server_config_for_target("UnknownGroup")
        .unwrap_err();
    assert!(matches!(
        missing,
        OutboundError::UnknownProxyTarget(ref target) if target == "UnknownGroup"
    ));
}

#[test]
fn preserves_domain_name_address_without_local_resolution() {
    let target = OutboundTarget::domain("unresolvable.domain.invalid", 443).unwrap();
    let ss_target = to_ss_target(target).unwrap();
    let encoded = ss_target.shadowsocks_address().unwrap();
    assert_eq!(
        encoded,
        Address::DomainNameAddress("unresolvable.domain.invalid".to_owned(), 443)
    );
}

#[tokio::test]
async fn unknown_target_is_rejected_and_stop_terminates_outbound() {
    let outbound = SsOutbound::new(test_multi_user_config()).unwrap();

    let tcp_err = outbound
        .connect_tcp(
            "NoSuchTarget",
            OutboundTarget::domain("example.com", 443).unwrap(),
        )
        .await
        .err()
        .unwrap();
    assert!(matches!(
        tcp_err,
        OutboundError::UnknownProxyTarget(ref name) if name == "NoSuchTarget"
    ));

    let udp_err = outbound.open_udp("NoSuchTarget").await.err().unwrap();
    assert!(matches!(
        udp_err,
        OutboundError::UnknownProxyTarget(ref name) if name == "NoSuchTarget"
    ));

    let udp_assoc = outbound.open_udp("GroupA").await.unwrap();
    assert!(!outbound.is_stopped());
    outbound.stop();
    assert!(outbound.is_stopped());

    let send_err = udp_assoc
        .send(Target::domain("example.com", 53).unwrap(), b"query")
        .await
        .unwrap_err();
    assert_eq!(send_err.kind(), io::ErrorKind::Interrupted);

    let after_stop = outbound.open_udp("GLOBAL").await.err().unwrap();
    assert!(matches!(
        after_stop,
        OutboundError::Io(ref error) if error.kind() == io::ErrorKind::Interrupted
    ));
}
