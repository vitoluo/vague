use aes::Aes256;
use fpe::ff1::{BinaryNumeralString, FF1};

use super::{ClientIdAllocator, ClientIdError};

#[test]
fn fpe_061_even_byte_regression_vector() {
    // fpe 0.6.1官方偶数长度回归向量：AES256全零密钥、空tweak、radix-2。
    let cipher = FF1::<Aes256>::new(&[0_u8; 32], 2).unwrap();
    let input = BinaryNumeralString::from_bytes_le(&[0_u8; 4]);

    assert_eq!(
        cipher.encrypt(&[], &input).unwrap().to_bytes_le(),
        [0x7b, 0xf9, 0x04, 0x1b]
    );
}

#[test]
fn aes128_eight_byte_encoding_has_a_fixed_round_trip() {
    let key = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    let cipher = FF1::<aes::Aes128>::new(&key, 2).unwrap();
    let value = 0x0123_4567_89ab_cdef_u64;
    let plain = value.to_le_bytes();
    let encrypted = cipher
        .encrypt(&[], &BinaryNumeralString::from_bytes_le(&plain))
        .unwrap()
        .to_bytes_le();
    // 本项目固定AES128向量只验证端序，不是官方向量；抽样向量不作为唯一性证明。
    assert_eq!(encrypted, [0x40, 0x9d, 0x1a, 0x7b, 0xae, 0x11, 0x95, 0xba]);

    let decrypted = cipher
        .decrypt(&[], &BinaryNumeralString::from_bytes_le(&encrypted))
        .unwrap()
        .to_bytes_le();
    assert_eq!(decrypted, plain);

    for boundary in [0_u64, u64::MAX] {
        let plain = boundary.to_le_bytes();
        let encrypted = cipher
            .encrypt(&[], &BinaryNumeralString::from_bytes_le(&plain))
            .unwrap()
            .to_bytes_le();
        assert_eq!(encrypted.len(), 8);
        let decrypted = cipher
            .decrypt(&[], &BinaryNumeralString::from_bytes_le(&encrypted))
            .unwrap()
            .to_bytes_le();
        assert_eq!(decrypted, plain);
    }
}

#[test]
fn allocator_consumes_zero_and_max_without_wrapping() {
    let zero = ClientIdAllocator::with_key([0x31; 16], 0).unwrap();
    assert!(zero.allocate().is_ok());
    assert!(zero.allocate().is_ok());

    let maximum = ClientIdAllocator::with_key([0x42; 16], u64::MAX).unwrap();
    assert!(maximum.allocate().is_ok());
    assert_eq!(maximum.allocate(), Err(ClientIdError::Exhausted));
}
