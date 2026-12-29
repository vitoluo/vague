use std::time::Duration;

use tokio::time::Instant;

const REPLAY_BITMAP_BYTES: usize = 1024;
const REPLAY_BITMAP_BITS: u64 = (REPLAY_BITMAP_BYTES * 8) as u64;
const REPLAY_BACKWARD_DISTANCE: u64 = 8128;
const OLD_SERVER_ID_IDLE: Duration = Duration::from_secs(60);

struct PacketWindow {
    highest: Option<u64>,
    seen: [u8; REPLAY_BITMAP_BYTES],
}

impl PacketWindow {
    fn new() -> Self {
        Self {
            highest: None,
            seen: [0; REPLAY_BITMAP_BYTES],
        }
    }

    fn accept(&mut self, packet_id: u64) -> bool {
        if let Some(highest) = self.highest {
            if packet_id < highest && highest - packet_id > REPLAY_BACKWARD_DISTANCE {
                return false;
            }

            if packet_id > highest {
                let advance = packet_id - highest;
                if advance >= REPLAY_BITMAP_BITS {
                    self.seen.fill(0);
                } else {
                    let mut next = highest + 1;
                    loop {
                        self.clear(next);
                        if next == packet_id {
                            break;
                        }
                        next += 1;
                    }
                }
                self.highest = Some(packet_id);
            }
        } else {
            self.highest = Some(packet_id);
        }

        let (byte, mask) = Self::position(packet_id);
        #[allow(
            clippy::indexing_slicing,
            reason = "(packet_id % 8192) / 8 恒小于 1024"
        )]
        let slot = &mut self.seen[byte];
        if *slot & mask != 0 {
            return false;
        }
        *slot |= mask;
        true
    }

    fn clear(&mut self, packet_id: u64) {
        let (byte, mask) = Self::position(packet_id);
        #[allow(
            clippy::indexing_slicing,
            reason = "(packet_id % 8192) / 8 恒小于 1024"
        )]
        {
            self.seen[byte] &= !mask;
        }
    }

    fn position(packet_id: u64) -> (usize, u8) {
        let bit = (packet_id % REPLAY_BITMAP_BITS) as usize;
        (bit / 8, 1 << (bit % 8))
    }
}

struct ServerSlot {
    id: u64,
    packets: PacketWindow,
    last_valid: Instant,
}

impl ServerSlot {
    fn new(id: u64, packet_id: u64, now: Instant) -> Self {
        let mut packets = PacketWindow::new();
        let accepted = packets.accept(packet_id);
        debug_assert!(accepted);
        Self {
            id,
            packets,
            last_valid: now,
        }
    }

    fn accept(&mut self, packet_id: u64, now: Instant) -> bool {
        if !self.packets.accept(packet_id) {
            return false;
        }
        self.last_valid = now;
        true
    }
}

/// 为一个client ID保留current和old两个相互独立的server窗口。
pub(crate) struct ServerReplay {
    current: Option<ServerSlot>,
    old: Option<ServerSlot>,
}

impl ServerReplay {
    pub(crate) fn new() -> Self {
        Self {
            current: None,
            old: None,
        }
    }

    pub(crate) fn accept(&mut self, server_id: u64, packet_id: u64, now: Instant) -> bool {
        if let Some(current) = self.current.as_mut()
            && current.id == server_id
        {
            return current.accept(packet_id, now);
        }

        if let Some(old) = self.old.as_mut()
            && old.id == server_id
        {
            return old.accept(packet_id, now);
        }

        if self.current.is_none() {
            self.current = Some(ServerSlot::new(server_id, packet_id, now));
            return true;
        }

        if self.old.is_none() {
            self.old = self.current.take();
            self.current = Some(ServerSlot::new(server_id, packet_id, now));
            return true;
        }

        let can_replace_old = self.old.as_ref().is_some_and(|old| {
            now.checked_duration_since(old.last_valid)
                .is_some_and(|elapsed| elapsed >= OLD_SERVER_ID_IDLE)
        });
        if !can_replace_old {
            return false;
        }

        self.old = self.current.take();
        self.current = Some(ServerSlot::new(server_id, packet_id, now));
        true
    }
}

#[cfg(test)]
#[path = "replay_test.rs"]
mod tests;
