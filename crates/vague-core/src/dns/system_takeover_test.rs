use super::validate_macos_interface_name;
use std::io;

#[test]
fn accepts_utun_names_with_numeric_suffixes() {
    for interface_name in ["utun0", "utun1", "utun12"] {
        assert!(validate_macos_interface_name(interface_name).is_ok());
    }
}

#[test]
fn rejects_utun_names_without_numeric_suffixes() {
    for interface_name in ["utun", "utunx", "utun1x", "en0"] {
        let error = validate_macos_interface_name(interface_name).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    }
}
