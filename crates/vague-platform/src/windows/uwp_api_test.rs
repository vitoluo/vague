use std::ffi::c_void;

use super::{
    ERROR_SUCCESS, MAX_UTF16_LENGTH, copy_sid, format_network_isolation_error,
    free_app_containers_succeeded, read_utf16,
};

#[test]
fn formats_win32_network_isolation_error() {
    let error = format_network_isolation_error("NetworkIsolationEnumAppContainers", 87);

    assert!(error.contains("NetworkIsolationEnumAppContainers"));
    assert!(error.contains("0x00000057"));
    assert!(error.contains("参数无效"));
    assert!(error.contains("："));
}

#[test]
fn formats_access_denied_network_isolation_error() {
    let error = format_network_isolation_error("NetworkIsolationSetAppContainerConfig", 5);

    assert!(error.contains("NetworkIsolationSetAppContainerConfig"));
    assert!(error.contains("0x00000005"));
    assert!(error.contains("权限不足"));
}

#[test]
fn accepts_bool_true_and_hresult_success_for_free_app_containers() {
    assert!(free_app_containers_succeeded(ERROR_SUCCESS));
    assert!(free_app_containers_succeeded(1));
    assert!(!free_app_containers_succeeded(2));
}

#[test]
fn copy_sid_rejects_invalid_sid_before_copying() {
    let mut sid = vec![0u8; 8 + 15 * 4];
    sid[0] = 2;

    // SAFETY: `sid` 缓冲区在调用期间有效，测试数据故意不是合法 SID。
    let error =
        unsafe { copy_sid(sid.as_mut_ptr().cast::<c_void>()) }.expect_err("无效 SID 应被拒绝");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
    assert!(error.to_string().contains("UWP SID 无效"));
}

#[test]
fn read_utf16_stops_at_the_scan_limit() {
    let value = vec![b'x' as u16; MAX_UTF16_LENGTH];

    assert_eq!(
        // SAFETY: `value` 含完整扫描上限长度的可读 UTF-16 单元，且没有提前终止符。
        unsafe { read_utf16(value.as_ptr()) },
        None
    );
}
