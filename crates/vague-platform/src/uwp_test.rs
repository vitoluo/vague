use super::{LoopbackSid, set_loopback_sids, sid_words};

#[test]
fn rejects_empty_and_truncated_sid_buffers() {
    for sid in [Vec::new(), vec![1, 1, 0, 0, 0, 0, 0, 0]] {
        let error = set_loopback_sids(&[LoopbackSid { sid, attributes: 0 }])
            .expect_err("无效 SID 应在调用 Windows API 前被拒绝");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }
}

#[test]
fn rejects_sid_buffers_with_trailing_bytes() {
    let error = set_loopback_sids(&[LoopbackSid {
        sid: vec![1, 0, 0, 0, 0, 0, 0, 0, 0],
        attributes: 0,
    }])
    .expect_err("含尾随字节的 SID 应被拒绝");

    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn sid_word_storage_preserves_each_entry_byte_order() {
    let first = vec![1, 2, 3, 4, 5, 6, 7, 8];
    let second = vec![9, 10, 11, 12, 13, 14, 15, 16];
    let first_words = sid_words(&first);
    let second_words = sid_words(&second);

    assert_eq!(
        first_words
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<_>>(),
        first
    );
    assert_eq!(
        second_words
            .iter()
            .flat_map(|word| word.to_ne_bytes())
            .collect::<Vec<_>>(),
        second
    );
}
