//! What small streams may do before others (`TransportConfig::small_streams_first`)

use crate::{Duration, Instant};

/// Packets that small streams may send ahead of the pacer in one round trip
const PACKETS_A_ROUND: u8 = 4;

/// Counts those packets
#[derive(Default)]
pub(super) struct SmallStreamPackets {
    round_began: Option<Instant>,
    sent: u8,
}

impl SmallStreamPackets {
    /// Whether one more may go now. It counts as sent.
    pub(super) fn take(&mut self, now: Instant, rtt: Duration) -> bool {
        if self.round_began.is_none_or(|began| now >= began + rtt) {
            self.round_began = Some(now);
            self.sent = 0;
        }
        let may = self.sent < PACKETS_A_ROUND;
        self.sent += u8::from(may);
        may
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_packets_a_round() {
        let rtt = Duration::from_millis(100);
        let start = Instant::now();
        let mut packets = SmallStreamPackets::default();
        let mut taken = |at| (0..10).filter(|_| packets.take(at, rtt)).count();
        assert_eq!(taken(start), 4);
        assert_eq!(taken(start + rtt / 2), 0);
        assert_eq!(taken(start + rtt), 4);
    }
}
