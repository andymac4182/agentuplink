use std::{collections::VecDeque, ops::Range};

use bytes::{Buf, Bytes};

use crate::{VarInt, range_set::RangeSet};

/// Buffer of outgoing retransmittable stream data
#[derive(Default, Debug)]
pub(super) struct SendBuffer {
    /// Data queued by the application but not yet acknowledged. May or may not have been sent.
    unacked_segments: VecDeque<Bytes>,
    /// Total size of `unacked_segments`
    unacked_len: usize,
    /// Acknowledged bytes removed from the first segment's view but still held by its allocation
    front_trimmed: usize,
    /// The first offset that hasn't been written by the application, i.e. the offset past the end of `unacked`
    offset: u64,
    /// The first offset that hasn't been sent
    ///
    /// Always lies in (offset - unacked.len())..offset
    unsent: u64,
    /// Acknowledged ranges which couldn't be discarded yet as they don't include the earliest
    /// offset in `unacked`
    // TODO: Recover storage from these by compacting (#700)
    acks: RangeSet,
    /// Previously transmitted ranges deemed lost
    retransmits: RangeSet,
}

impl SendBuffer {
    /// Construct an empty buffer at the initial offset
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Append application data to the end of the stream
    pub(super) fn write(&mut self, data: Bytes) {
        self.unacked_len += data.len();
        self.offset += data.len() as u64;
        self.unacked_segments.push_back(data);
    }

    /// Discard a range of acknowledged stream data
    pub(super) fn ack(&mut self, mut range: Range<u64>) {
        // Clamp the range to data which is still tracked
        let base_offset = self.offset - self.unacked_len as u64;
        range.start = base_offset.max(range.start);
        range.end = base_offset.max(range.end);

        if range.is_empty() {
            return;
        }
        // A contiguous ACK with no gaps needs no range-set insertion.
        // For reordered ACKs, insert coalesces overlapping and adjacent
        // ranges, so at most one merged prefix can reach the front.
        if range.start != base_offset || !self.acks.is_empty() {
            self.acks.insert(range);
            if self.acks.min() != Some(base_offset) {
                return;
            }
            range = self.acks.pop_min().unwrap();
        }
        let mut to_advance = (range.end - base_offset) as usize;
        self.unacked_len -= to_advance;
        while to_advance > 0 {
            let front = self
                .unacked_segments
                .front_mut()
                .expect("Expected buffered data");

            if front.len() <= to_advance {
                to_advance -= front.len();
                self.unacked_segments.pop_front();
                self.front_trimmed = 0;
            } else {
                front.advance(to_advance);
                self.front_trimmed += to_advance;
                to_advance = 0;
            }
        }

        // Keep a small descriptor array across ACKs, with no payload retained.
        // A large ACK that drains many segments needs at most one shrink.
        const KEEP: usize = 4;
        let capacity = self.unacked_segments.capacity();
        if capacity > KEEP && self.unacked_segments.len() * 4 < capacity {
            self.unacked_segments.shrink_to(KEEP);
        }
    }

    /// Compute the next range to transmit on this stream and update state to account for that
    /// transmission.
    ///
    /// `max_len` here includes the space which is available to transmit the
    /// offset and length of the data to send. The caller has to guarantee that
    /// there is at least enough space available to write maximum-sized metadata
    /// (8 byte offset + 8 byte length).
    ///
    /// The method returns a tuple:
    /// - The first return value indicates the range of data to send
    /// - The second return value indicates whether the length needs to be encoded
    ///   in the STREAM frames metadata (`true`), or whether it can be omitted
    ///   since the selected range will fill the whole packet.
    pub(super) fn poll_transmit(&mut self, mut max_len: usize) -> (Range<u64>, bool) {
        debug_assert!(max_len >= 8 + 8);
        let mut encode_length = false;

        if let Some(range) = self.retransmits.pop_min() {
            // Retransmit sent data

            // When the offset is known, we know how many bytes are required to encode it.
            // Offset 0 requires no space
            if range.start != 0 {
                max_len -= VarInt::size(unsafe { VarInt::from_u64_unchecked(range.start) });
            }
            if range.end - range.start < max_len as u64 {
                encode_length = true;
                max_len -= 8;
            }

            let end = range.end.min((max_len as u64).saturating_add(range.start));
            if end != range.end {
                self.retransmits.insert(end..range.end);
            }
            return (range.start..end, encode_length);
        }

        // Transmit new data

        // When the offset is known, we know how many bytes are required to encode it.
        // Offset 0 requires no space
        if self.unsent != 0 {
            max_len -= VarInt::size(unsafe { VarInt::from_u64_unchecked(self.unsent) });
        }
        if self.offset - self.unsent < max_len as u64 {
            encode_length = true;
            max_len -= 8;
        }

        let end = self
            .offset
            .min((max_len as u64).saturating_add(self.unsent));
        let result = self.unsent..end;
        self.unsent = end;
        (result, encode_length)
    }

    /// Append one complete STREAM payload to the packet. A write often
    /// fits in the last segment, even with a long queue awaiting ACKs.
    /// Seek once per frame even when writes are fragmented.
    pub(super) fn append_range(&self, offsets: Range<u64>, packet: &mut Vec<u8>) {
        if offsets.is_empty() {
            return; // FIN-only frame
        }
        let last = self
            .unacked_segments
            .back()
            .expect("expected buffered data");
        let last_start = self.offset - last.len() as u64;
        if offsets.start >= last_start {
            let start = (offsets.start - last_start) as usize;
            let end = (offsets.end - last_start) as usize;
            packet.extend_from_slice(&last[start..end]);
            return;
        }

        let base = self.offset - self.unacked_len as u64;
        let mut skip = (offsets.start - base) as usize;
        let mut remaining = (offsets.end - offsets.start) as usize;
        // A short write can span the newest few segments. Locate its
        // start from the closer end by byte distance, then copy forwards.
        let mut first = 0;
        if skip > self.unacked_len / 2 {
            first = self.unacked_segments.len();
            let mut start = self.unacked_len;
            while start > skip {
                first -= 1;
                start -= self.unacked_segments[first].len();
            }
            skip -= start;
        }
        for segment in self.unacked_segments.range(first..) {
            if skip >= segment.len() {
                skip -= segment.len();
                continue;
            }
            let len = remaining.min(segment.len() - skip);
            packet.extend_from_slice(&segment[skip..skip + len]);
            remaining -= len;
            if remaining == 0 {
                return;
            }
            skip = 0;
        }
        unreachable!("STREAM range outside of buffered data");
    }

    /// Release abandoned data while preserving the final offset for RESET_STREAM
    pub(super) fn discard(&mut self) {
        *self = Self {
            offset: self.offset,
            unsent: self.offset,
            ..Self::default()
        };
    }

    /// Queue a range of sent but unacknowledged data to be retransmitted
    pub(super) fn retransmit(&mut self, range: Range<u64>) {
        debug_assert!(range.end <= self.unsent, "unsent data can't be lost");
        self.retransmits.insert(range);
    }

    pub(super) fn retransmit_all_for_0rtt(&mut self) {
        debug_assert_eq!(self.offset, self.unacked_len as u64);
        self.unsent = 0;
    }

    /// First stream offset unwritten by the application, i.e. the offset that the next write will
    /// begin at
    pub(super) fn offset(&self) -> u64 {
        self.offset
    }

    /// Whether all sent data has been acknowledged
    pub(super) fn is_fully_acked(&self) -> bool {
        self.unacked_len == 0
    }

    /// Whether there's data to send
    ///
    /// There may be sent unacknowledged data even when this is false.
    pub(super) fn has_unsent_data(&self) -> bool {
        self.unsent != self.offset || !self.retransmits.is_empty()
    }

    /// Bytes still retained from application writes, including acknowledged data
    pub(super) fn buffered(&self) -> u64 {
        (self.unacked_len + self.front_trimmed) as u64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "manual QUIC layout report"]
    fn idle_quic_layout() {
        use crate::connection::tests::{layout, slots};

        layout::<SendBuffer>();
        layout::<Bytes>();
        for count in [1, 64] {
            println!("fixture stream segments={count}");
            let mut buffer = SendBuffer::new();
            for _ in 0..count {
                buffer.write(Bytes::from_static(b"x"));
            }
            let segments = &buffer.unacked_segments;
            slots("stream_filled", segments.len(), segments.capacity());
            assert_eq!(buffer.poll_transmit(128).0, 0..count);
            buffer.ack(0..count);
            let segments = &buffer.unacked_segments;
            assert!(segments.is_empty());
            slots("stream_acked", segments.len(), segments.capacity());
        }
    }

    #[test]
    fn fragment_with_length() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => 13 byte data isn't enough
        // with 8 bytes reserved for length 11 payload bytes will fit
        assert_eq!(buf.poll_transmit(19), (0..11, true));
        assert_eq!(
            buf.poll_transmit(MSG.len() + 16 - 11),
            (11..MSG.len() as u64, true)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true)
        );
    }

    #[test]
    fn fragment_without_length() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with some extra data!";
        buf.write(MSG.into());
        // 0 byte offset => 19 bytes left => can be filled by 34 bytes payload
        assert_eq!(buf.poll_transmit(19), (0..19, false));
        assert_eq!(
            buf.poll_transmit(MSG.len() - 19 + 1),
            (19..MSG.len() as u64, false)
        );
        assert_eq!(
            buf.poll_transmit(58),
            (MSG.len() as u64..MSG.len() as u64, true)
        );
    }

    #[test]
    fn reserves_encoded_offset() {
        let mut buf = SendBuffer::new();

        // Pretend we have more than 1 GB of data in the buffer
        let chunk: Bytes = Bytes::from_static(&[0; 1024 * 1024]);
        for _ in 0..1025 {
            buf.write(chunk.clone());
        }

        const SIZE1: u64 = 64;
        const SIZE2: u64 = 16 * 1024;
        const SIZE3: u64 = 1024 * 1024 * 1024;

        // Offset 0 requires no space
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        buf.retransmit(0..16);
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        let mut transmitted = 16u64;

        // Offset 16 requires 1 byte
        assert_eq!(
            buf.poll_transmit((SIZE1 - transmitted + 1) as usize),
            (transmitted..SIZE1, false)
        );
        buf.retransmit(transmitted..SIZE1);
        assert_eq!(
            buf.poll_transmit((SIZE1 - transmitted + 1) as usize),
            (transmitted..SIZE1, false)
        );
        transmitted = SIZE1;

        // Offset 64 requires 2 bytes
        assert_eq!(
            buf.poll_transmit((SIZE2 - transmitted + 2) as usize),
            (transmitted..SIZE2, false)
        );
        buf.retransmit(transmitted..SIZE2);
        assert_eq!(
            buf.poll_transmit((SIZE2 - transmitted + 2) as usize),
            (transmitted..SIZE2, false)
        );
        transmitted = SIZE2;

        // Offset 16384 requires requires 4 bytes
        assert_eq!(
            buf.poll_transmit((SIZE3 - transmitted + 4) as usize),
            (transmitted..SIZE3, false)
        );
        buf.retransmit(transmitted..SIZE3);
        assert_eq!(
            buf.poll_transmit((SIZE3 - transmitted + 4) as usize),
            (transmitted..SIZE3, false)
        );
        transmitted = SIZE3;

        // Offset 1GB requires 8 bytes
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false)
        );
        buf.retransmit(transmitted..transmitted + chunk.len() as u64);
        assert_eq!(
            buf.poll_transmit(chunk.len() + 8),
            (transmitted..transmitted + chunk.len() as u64, false)
        );
    }

    #[test]
    fn multiple_segments() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        const MSG_LEN: u64 = MSG.len() as u64;

        const SEG1: &[u8] = b"He";
        buf.write(SEG1.into());
        const SEG2: &[u8] = b"llo,";
        buf.write(SEG2.into());
        const SEG3: &[u8] = b" w";
        buf.write(SEG3.into());
        const SEG4: &[u8] = b"o";
        buf.write(SEG4.into());
        const SEG5: &[u8] = b"rld!";
        buf.write(SEG5.into());

        assert_eq!(aggregate_unacked(&buf), MSG);

        assert_eq!(buf.poll_transmit(16), (0..8, true));
        let mut packet = Vec::new();
        buf.append_range(0..8, &mut packet);
        assert_eq!(packet, &MSG[..8]);

        assert_eq!(buf.poll_transmit(16), (8..MSG_LEN, true));
        buf.append_range(8..MSG_LEN, &mut packet);
        assert_eq!(packet, MSG);

        assert_eq!(buf.poll_transmit(42), (MSG_LEN..MSG_LEN, true));

        // Now drain the segments
        buf.ack(0..1);
        assert_eq!(aggregate_unacked(&buf), &MSG[1..]);
        buf.ack(0..3);
        assert_eq!(aggregate_unacked(&buf), &MSG[3..]);
        buf.ack(3..5);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(7..9);
        assert_eq!(aggregate_unacked(&buf), &MSG[5..]);
        buf.ack(4..7);
        assert_eq!(aggregate_unacked(&buf), &MSG[9..]);
        buf.ack(0..MSG_LEN);
        assert_eq!(aggregate_unacked(&buf), &[] as &[u8]);
    }

    #[test]
    fn frame_across_trimmed_and_wrapped_segments() {
        let mut buf = SendBuffer::new();
        let mut packet = vec![42];
        buf.append_range(0..0, &mut packet);
        assert_eq!(packet, [42]);
        for chunk in [b"abc", b"def", b"ghi", b"jkl"] {
            buf.write(Bytes::from_static(chunk));
        }
        assert_eq!(buf.poll_transmit(64).0, 0..12);
        buf.ack(0..7);
        assert_eq!(buf.buffered(), 6); // 'g' still backs the first slice
        buf.write(Bytes::from_static(b"mn"));
        buf.write(Bytes::from_static(b"opqrst"));
        assert_eq!(buf.poll_transmit(64).0, 12..20);

        let data = b"abcdefghijklmnopqrst";
        for start in 7..=data.len() {
            for end in start..=data.len() {
                packet.truncate(1);
                buf.append_range(start as u64..end as u64, &mut packet);
                assert_eq!(packet[0], 42);
                assert_eq!(&packet[1..], &data[start..end]);
            }
        }
        buf.retransmit(8..17);
        let (range, _) = buf.poll_transmit(64);
        assert_eq!(range, 8..17);
        packet.clear();
        buf.append_range(range, &mut packet);
        assert_eq!(packet, &data[8..17]);
        buf.ack(7..20);
        assert_eq!(buf.buffered(), 0);
        buf.append_range(20..20, &mut packet);
        assert_eq!(packet, &data[8..17]);
    }

    #[test]
    fn retransmit() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with extra data!";
        buf.write(MSG.into());
        // Transmit two frames
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (16..23, true));
        // Lose the first, but not the second
        buf.retransmit(0..16);
        // Ensure we only retransmit the lost frame, then continue sending fresh data
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (23..MSG.len() as u64, true));
        // Lose the second frame
        buf.retransmit(16..23);
        assert_eq!(buf.poll_transmit(16), (16..23, true));
    }

    #[test]
    fn ack() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world!";
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..8, true));
        buf.ack(0..8);
        assert_eq!(aggregate_unacked(&buf), &MSG[8..]);
    }

    #[test]
    fn drained_queue_reuses_descriptors_but_releases_payloads() {
        let mut buf = SendBuffer::new();
        let data = Bytes::from(vec![42u8; 16]);
        for _ in 0..64 {
            buf.write(data.clone());
        }
        let peak = buf.unacked_segments.capacity();
        assert_eq!(buf.poll_transmit(2048).0, 0..1024);
        buf.ack(0..1024);
        assert!(data.is_unique());
        assert_eq!(buf.buffered(), 0);
        let idle = buf.unacked_segments.capacity();
        assert!((4..peak).contains(&idle));
        for _ in 0..4 {
            buf.write(data.clone());
        }
        assert_eq!(buf.unacked_segments.capacity(), idle);
        assert_eq!(buf.poll_transmit(128).0, 1024..1088);
        buf.ack(1024..1088);
        assert!(data.is_unique());
        assert_eq!(buf.buffered(), 0);
        assert_eq!(buf.unacked_segments.capacity(), idle);
    }

    #[test]
    fn ordered_ack_then_overlapping_gaps_and_duplicates() {
        let mut buf = SendBuffer::new();
        for chunk in [b"abcd", b"efgh", b"ijkl", b"mnop"] {
            buf.write(Bytes::from_static(chunk));
        }
        assert_eq!(buf.poll_transmit(64).0, 0..16);
        buf.ack(0..2);
        buf.ack(0..1);
        buf.ack(2..2);
        assert_eq!(buf.buffered(), 16);
        assert_eq!(aggregate_unacked(&buf), b"cdefghijklmnop");
        buf.ack(10..13);
        buf.ack(6..8);
        buf.ack(7..9);
        buf.ack(0..6);
        assert_eq!(aggregate_unacked(&buf), b"jklmnop");
        assert_eq!(buf.buffered(), 8);
        buf.ack(9..11);
        assert_eq!(aggregate_unacked(&buf), b"nop");
        assert_eq!(buf.buffered(), 4);
        assert!(buf.acks.is_empty());
        buf.ack(12..16);
        buf.ack(0..16);
        assert!(buf.is_fully_acked());
        assert_eq!(buf.buffered(), 0);
    }

    #[test]
    fn reordered_ack() {
        let mut buf = SendBuffer::new();
        const MSG: &[u8] = b"Hello, world with extra data!";
        buf.write(MSG.into());
        assert_eq!(buf.poll_transmit(16), (0..16, false));
        assert_eq!(buf.poll_transmit(16), (16..23, true));
        buf.ack(16..23);
        assert_eq!(aggregate_unacked(&buf), MSG);
        buf.ack(0..16);
        assert_eq!(aggregate_unacked(&buf), &MSG[23..]);
        assert!(buf.acks.is_empty());
    }

    fn aggregate_unacked(buf: &SendBuffer) -> Vec<u8> {
        let mut result = Vec::new();
        for segment in buf.unacked_segments.iter() {
            result.extend_from_slice(&segment[..]);
        }
        result
    }
}
