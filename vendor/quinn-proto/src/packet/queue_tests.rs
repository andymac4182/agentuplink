//! Exercise the same handoff with and without compact-quic-events. The
//! synthetic headers need only pass invariant decoding, before decryption.

use std::alloc::Layout;

use super::{FixedLengthConnectionIdParser, PartialDecode, SpaceId};
use crate::{
    ConnectionEvent, DEFAULT_SUPPORTED_VERSIONS, EcnCodepoint, Instant, MAX_CID_SIZE,
    shared::{ConnectionEventInner, DatagramConnectionEvent},
};

const INITIAL: &[u8] = &[0xc0, 0, 0, 0, 1, 1, 9, 1, 8, 2, 7, 6, 1, 5];
const HANDSHAKE: &[u8] = &[0xe0, 0, 0, 0, 1, 1, 9, 1, 8, 1, 4];
const ZERO_RTT: &[u8] = &[0xd0, 0, 0, 0, 1, 1, 9, 1, 8, 1, 2];
const RETRY: &[u8] = &[0xf0, 0, 0, 0, 1, 1, 9, 1, 8, 3];
const VERSION: &[u8] = &[0xc7, 0, 0, 0, 0, 1, 9, 1, 8, 0, 0, 0, 1];
const SHORT: &[u8] = &[0x60, 9, 3, 2, 1];

fn decode(data: &[u8], cid_len: usize, ecn: Option<EcnCodepoint>) -> DatagramConnectionEvent {
    let (first_decode, remaining) = PartialDecode::new(
        data.into(),
        &FixedLengthConnectionIdParser::new(cid_len),
        DEFAULT_SUPPORTED_VERSIONS,
        false,
    )
    .unwrap();
    DatagramConnectionEvent {
        now: Instant::now(),
        remote: "[::1]:4433".parse().unwrap(),
        ecn,
        first_decode,
        remaining,
    }
}

fn roundtrip(event: DatagramConnectionEvent) -> DatagramConnectionEvent {
    let first = event.first_decode.data().as_ptr();
    let tail = event.remaining.as_ref().map(|bytes| bytes.as_ptr());
    let expected = event.clone();
    let ConnectionEventInner::Datagram(queued) = ConnectionEvent::datagram(event).0 else {
        panic!("expected a datagram");
    };
    let restored = queued.unpack();
    // Includes the exact cursor position, token range, spin bit, CIDs,
    // timestamp, source address, ECN and all bytes, including the remainder.
    assert!(restored == expected);
    assert_eq!(restored.first_decode.data().as_ptr(), first);
    assert_eq!(
        restored.remaining.as_ref().map(|bytes| bytes.as_ptr()),
        tail
    );
    restored
}

#[test]
fn event_layout() {
    let event = Layout::new::<ConnectionEvent>();
    let raw = Layout::new::<DatagramConnectionEvent>();
    println!(
        "compact={} event={event:?} raw={raw:?} partial={:?} slots32={}",
        cfg!(feature = "compact-quic-events"),
        Layout::new::<PartialDecode>(),
        size_of::<[ConnectionEvent; 32]>(),
    );
    assert_eq!(event.align(), raw.align());
    if cfg!(feature = "compact-quic-events") {
        assert!(event.size() < raw.size());
    } else {
        assert_eq!(event, raw);
    }
    // Pin the observed layouts only for the target families in this trial.
    #[cfg(all(
        target_pointer_width = "64",
        any(target_os = "macos", target_os = "linux")
    ))]
    {
        let expected = if cfg!(feature = "compact-quic-events") {
            112
        } else {
            208
        };
        assert_eq!((event.size(), event.align()), (expected, 8));
        assert_eq!(size_of::<PartialDecode>(), 120);
        assert_eq!(size_of::<super::ProtectedHeader>(), 80);
        assert_eq!(size_of::<(super::ProtectedHeader, bytes::BytesMut)>(), 112);
    }
}

#[test]
fn short_headers_preserve_spin_and_cid_boundaries() {
    for len in [0, 1, MAX_CID_SIZE] {
        for (first, ecn) in [(0x40, None), (0x60, Some(EcnCodepoint::Ect1))] {
            let mut data = [0x42; MAX_CID_SIZE + 5];
            data[0] = first;
            let event = roundtrip(decode(&data, len, ecn));
            assert_eq!(event.first_decode.space(), Some(SpaceId::Data));
            assert_eq!(event.first_decode.dst_cid().len(), len);
            assert!(event.remaining.is_none());
        }
    }
}

#[test]
fn long_headers_preserve_initial_zero_rtt_handshake_retry_and_version() {
    for (data, space, zero_rtt) in [
        (INITIAL, Some(SpaceId::Initial), false),
        (ZERO_RTT, Some(SpaceId::Data), true),
        (HANDSHAKE, Some(SpaceId::Handshake), false),
        (RETRY, None, false),
        (VERSION, None, false),
    ] {
        let packet = roundtrip(decode(data, 1, Some(EcnCodepoint::Ect0))).first_decode;
        assert!(packet.has_long_header());
        assert_eq!(packet.space(), space);
        assert_eq!(packet.is_0rtt(), zero_rtt);
        assert_eq!(
            packet.initial_header().is_some(),
            space == Some(SpaceId::Initial)
        );
    }
}

#[test]
fn coalesced_tail_keeps_its_order_and_storage() {
    let data = [INITIAL, HANDSHAKE, SHORT].concat();
    let event = roundtrip(decode(&data, 1, Some(EcnCodepoint::Ce)));
    assert_eq!(event.first_decode.len(), INITIAL.len());
    let (next, rest) = PartialDecode::new(
        event.remaining.unwrap(),
        &FixedLengthConnectionIdParser::new(1),
        DEFAULT_SUPPORTED_VERSIONS,
        false,
    )
    .unwrap();
    assert_eq!(next.space(), Some(SpaceId::Handshake));
    assert_eq!(rest.as_deref(), Some(SHORT));
}

// The meter is process-wide. scripts/check-quic-event-allocations.sh links
// it only into the isolated test binary and runs exactly this one test.
#[cfg(au_queue_alloc)]
#[test]
fn allocation_counts() {
    use super::{PacketDecodeError, ProtectedHeader};
    use bytes::BytesMut;
    use queue_heap::snapshot;
    use std::hint::black_box;

    let coalesced = [INITIAL, HANDSHAKE, SHORT].concat();
    let header = size_of::<ProtectedHeader>();
    for (kind, data, bytes) in [
        ("short", SHORT, 0),
        ("initial", INITIAL, header),
        ("handshake", HANDSHAKE, header),
        ("0-RTT", ZERO_RTT, header),
        ("retry", RETRY, header),
        ("version", VERSION, header),
        (
            "coalesced",
            coalesced.as_slice(),
            size_of::<(ProtectedHeader, BytesMut)>(),
        ),
    ] {
        // Exclude decoding, including BytesMut::split_off's shared backing.
        let live_at_start = snapshot()[3];
        let event = decode(data, 1, Some(EcnCodepoint::Ect1));
        let before = snapshot();
        let queued = black_box(ConnectionEvent::datagram(black_box(event)));
        let held = snapshot();
        let ConnectionEventInner::Datagram(queued) = queued.0 else {
            panic!("expected a datagram");
        };
        let restored = black_box(queued.unpack());
        let after = snapshot();
        drop(black_box(restored));
        assert_eq!(snapshot()[3], live_at_start, "{kind} after delivery");

        // A closing connection can discard a still-queued datagram.
        let event = decode(data, 1, None);
        drop(black_box(ConnectionEvent::datagram(event)));
        assert_eq!(snapshot()[3], live_at_start, "{kind} after discard");

        let bytes = if cfg!(feature = "compact-quic-events") {
            bytes as u64
        } else {
            0
        };
        let [allocs, reallocs, requested, live] = before;
        let expected = [
            allocs + u64::from(bytes != 0),
            reallocs,
            requested + bytes,
            live + bytes,
        ];
        assert_eq!(held, expected, "{kind} queue");
        assert_eq!(&after[..3], &held[..3], "{kind} unpack");
        assert_eq!(after[3], live, "{kind} retained metadata");
        println!("{kind} allocations={} requested={bytes}", held[0] - allocs);
    }

    // Reject a declared length beyond the datagram before any boxing.
    let truncated = BytesMut::from(&HANDSHAKE[..HANDSHAKE.len() - 1]);
    let before = snapshot();
    let result = PartialDecode::new(
        black_box(truncated),
        &FixedLengthConnectionIdParser::new(1),
        DEFAULT_SUPPORTED_VERSIONS,
        false,
    );
    let after = snapshot();
    assert!(matches!(result, Err(PacketDecodeError::InvalidHeader(_))));
    assert_eq!(&after[..3], &before[..3]);
}
