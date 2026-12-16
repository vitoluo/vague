impl crate::tun_flow::TunSessionId {
    pub(crate) const fn test_id(value: u64) -> Self {
        Self(value)
    }
}

#[test]
fn ss_proxy_config_supports_user_psk_lookup_and_equality() {
    use std::collections::BTreeMap;

    use crate::SsProxyConfig;

    let endpoint = "127.0.0.1:8388".parse().unwrap();
    let single = SsProxyConfig::new(endpoint, "server-psk");
    assert!(single.user_psks().is_empty());
    assert_eq!(single.user_psk("GLOBAL"), None);

    let first = SsProxyConfig::with_user_psks(
        endpoint,
        "server-psk",
        BTreeMap::from([
            ("GLOBAL".to_owned(), "psk-global".to_owned()),
            ("ProxyA".to_owned(), "psk-a".to_owned()),
        ]),
    );
    let same = SsProxyConfig::with_user_psks(
        endpoint,
        "server-psk",
        [
            ("ProxyA".to_owned(), "psk-a".to_owned()),
            ("GLOBAL".to_owned(), "psk-global".to_owned()),
        ],
    );
    let changed = SsProxyConfig::with_user_psks(
        endpoint,
        "server-psk",
        [
            ("GLOBAL".to_owned(), "psk-global".to_owned()),
            ("ProxyA".to_owned(), "psk-b".to_owned()),
        ],
    );

    assert_eq!(first.user_psk("GLOBAL"), Some("psk-global"));
    assert_eq!(first.user_psk("ProxyA"), Some("psk-a"));
    assert_eq!(first.user_psk("Missing"), None);
    assert!(first == same);
    assert!(first != single);
    assert!(first != changed);
}
