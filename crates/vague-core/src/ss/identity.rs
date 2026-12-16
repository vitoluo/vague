use std::sync::Mutex;

use aes::Aes128;
use fpe::ff1::{BinaryNumeralString, FF1};
use rand::RngExt;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ClientIdError {
    Exhausted,
    StateLock,
    Cipher,
    Encoding,
}

struct CounterState {
    next: u64,
    exhausted: bool,
}

/// 每个核心代次共用一把独立随机密钥和不回绕的64位计数器。
pub(crate) struct ClientIdAllocator {
    cipher: FF1<Aes128>,
    state: Mutex<CounterState>,
}

impl ClientIdAllocator {
    pub(crate) fn new() -> Result<Self, ClientIdError> {
        let mut key = [0_u8; 16];
        rand::rng().fill(&mut key);
        Self::with_key(key, 0)
    }

    fn with_key(key: [u8; 16], next: u64) -> Result<Self, ClientIdError> {
        let cipher = FF1::<Aes128>::new(&key, 2).map_err(|_| ClientIdError::Cipher)?;
        Ok(Self {
            cipher,
            state: Mutex::new(CounterState {
                next,
                exhausted: false,
            }),
        })
    }

    pub(crate) fn allocate(&self) -> Result<u64, ClientIdError> {
        let value = {
            let mut state = self.state.lock().map_err(|_| ClientIdError::StateLock)?;
            if state.exhausted {
                return Err(ClientIdError::Exhausted);
            }

            let value = state.next;
            if value == u64::MAX {
                state.exhausted = true;
            } else {
                state.next = value + 1;
            }
            value
        };

        // 整个8字节小端编码覆盖radix-2的64位域，不截断FF1输出。
        // 每个计数值只消费一次且不回绕，完整域上的FF1置换因此保证身份输出唯一。
        let input = BinaryNumeralString::from_bytes_le(&value.to_le_bytes());
        let output = self
            .cipher
            .encrypt(&[], &input)
            .map_err(|_| ClientIdError::Cipher)?
            .to_bytes_le();
        let output: [u8; 8] = output.try_into().map_err(|_| ClientIdError::Encoding)?;
        Ok(u64::from_le_bytes(output))
    }
}

#[cfg(test)]
#[path = "identity_test.rs"]
mod tests;
