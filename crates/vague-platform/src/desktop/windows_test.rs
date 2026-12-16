use super::proxy_bypass_string;

#[test]
fn converts_ipv4_cidr_bypass_to_wildcards() {
    assert_eq!(
        proxy_bypass_string(&["192.168.1.0/24".to_owned(), "localhost".to_owned()]),
        "192.168.1.*;localhost"
    );
}

#[test]
fn preserves_single_ipv4_and_non_cidr_bypass_entries() {
    assert_eq!(
        proxy_bypass_string(&[
            "127.0.0.1".to_owned(),
            "127.0.0.1/32".to_owned(),
            "192.168.1.0/24".to_owned(),
            "example.invalid".to_owned(),
            "localhost".to_owned(),
            "<local>".to_owned(),
        ]),
        "127.0.0.1;127.0.0.1;192.168.1.*;example.invalid;localhost;<local>"
    );
}
