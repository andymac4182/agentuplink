#![feature(prelude_import)]
#![allow(
    dead_code,
    internal_features,
    non_snake_case,
    unexpected_cfgs,
    unused_attributes,
    unused_imports
)]

#[prelude_import]
use std::prelude::rust_2024::*;
extern crate core;

// The standalone driver has no external bytes crate. Only decode_owned
// needs these operations. Fail if a proof ever crosses that boundary.
extern crate self as bytes;
pub type Bytes = Vec<u8>;

pub trait Buf: Sized {
    fn try_into_mut(self) -> Result<Self, Self>;
    fn advance(&mut self, count: usize);
}

impl Buf for Bytes {
    fn try_into_mut(self) -> Result<Self, Self> {
        unimplemented!("owned frame conversion is outside the borrowed codec proofs")
    }

    fn advance(&mut self, _: usize) {
        unimplemented!("owned buffer advance is outside the borrowed codec proofs")
    }
}

#[path = "../../../crates/tunnel-protocol/src/frame.rs"]
mod frame;

use frame::{Frame, FrameKind, HEADER_LEN, MAX_FRAME_LEN};

#[kani::proof]
#[kani::unwind(16)]
fn decoder_preserves_all_fields_from_a_valid_network_order_header() {
    let epoch: u64 = kani::any();
    let generation: u64 = kani::any();
    let stream_id: u64 = kani::any();
    kani::assume(stream_id != 0);
    let sequence: u64 = kani::any();
    kani::assume(sequence != 0);
    let ack: u64 = kani::any();
    let mut encoded = [0_u8; HEADER_LEN];
    encoded[0..4].copy_from_slice(&frame::MAGIC);
    encoded[4] = frame::PROTOCOL_MAJOR;
    encoded[5] = FrameKind::Data.code();
    encoded[8..10].copy_from_slice(&(HEADER_LEN as u16).to_be_bytes());
    encoded[12..20].copy_from_slice(&epoch.to_be_bytes());
    encoded[20..28].copy_from_slice(&generation.to_be_bytes());
    encoded[28..36].copy_from_slice(&stream_id.to_be_bytes());
    encoded[36..44].copy_from_slice(&sequence.to_be_bytes());
    encoded[44..52].copy_from_slice(&ack.to_be_bytes());
    encoded[60..64].copy_from_slice(&0_u32.to_be_bytes());

    let decoded = Frame::decode(&encoded).expect("valid header decodes");
    assert_eq!(decoded.version, frame::PROTOCOL_MAJOR);
    assert_eq!(decoded.kind, FrameKind::Data);
    assert_eq!(decoded.flags, 0);
    assert_eq!(decoded.epoch, epoch);
    assert_eq!(decoded.generation, generation);
    assert_eq!(decoded.stream_id, stream_id);
    assert_eq!(decoded.sequence, sequence);
    assert_eq!(decoded.ack, ack);
    assert_eq!(decoded.window, 0);
    assert!(decoded.payload.is_empty());

    kani::cover!(stream_id == 19, "selected nonzero stream");
}

#[kani::proof]
#[kani::unwind(80)]
fn one_byte_data_frame_encode_decode_round_trip() {
    let payload_byte: u8 = kani::any();
    let mut payload = Vec::with_capacity(1);
    payload.push(payload_byte);
    let epoch: u64 = kani::any();
    let generation: u64 = kani::any();
    let ack: u64 = kani::any();
    let original = Frame::data(epoch, generation, 1, 1, ack, payload);

    let encoded = original.encode().expect("constructed DATA frame is valid");
    assert_eq!(encoded.len(), HEADER_LEN + 1);
    assert!(encoded.len() <= MAX_FRAME_LEN);
    assert_eq!(encoded[0], b'A');
    assert_eq!(encoded[1], b'T');
    assert_eq!(encoded[2], b'U');
    assert_eq!(encoded[3], b'N');
    assert_eq!(encoded[64], payload_byte);

    let decoded = Frame::decode(&encoded).expect("encoded frame decodes");
    assert_eq!(decoded.version, original.version);
    assert_eq!(decoded.kind, original.kind);
    assert_eq!(decoded.flags, original.flags);
    assert_eq!(decoded.epoch, epoch);
    assert_eq!(decoded.generation, generation);
    assert_eq!(decoded.stream_id, 1);
    assert_eq!(decoded.sequence, 1);
    assert_eq!(decoded.ack, ack);
    assert_eq!(decoded.window, 0);
    assert_eq!(decoded.payload.len(), 1);
    assert_eq!(decoded.payload[0], payload_byte);

    kani::cover!(payload_byte == 0, "zero DATA byte");
}

#[kani::proof]
#[kani::unwind(1)]
fn window_update_rejects_every_nonzero_acknowledgement() {
    let acknowledgement: u64 = kani::any();
    kani::assume(acknowledgement != 0);

    let update = Frame::new(
        FrameKind::WindowUpdate,
        7,
        11,
        19,
        0,
        acknowledgement,
        u64::MAX,
        Vec::new(),
    );

    assert!(matches!(
        update.validate(),
        Err(frame::FrameError::UnexpectedAcknowledgement {
            kind: FrameKind::WindowUpdate
        })
    ));

    kani::cover!(acknowledgement == 1, "one-byte logical acknowledgement");
}

#[kani::proof]
#[kani::unwind(1)]
fn data_frame_rejects_zero_sequence() {
    let frame = Frame::data(7, 11, 19, 0, 3, Vec::new());

    assert!(matches!(
        frame.validate(),
        Err(frame::FrameError::ZeroSequence {
            kind: FrameKind::Data
        })
    ));

    kani::cover!(frame.sequence == 0, "unsequenced DATA frame");
}

#[kani::proof]
#[kani::unwind(1)]
fn encoded_length_adds_the_fixed_header_to_payload_length() {
    let payload_byte: u8 = kani::any();
    let mut payload = Vec::with_capacity(1);
    payload.push(payload_byte);
    let frame = Frame::data(7, 11, 19, 1, 3, payload);

    assert_eq!(frame.encoded_len(), HEADER_LEN + 1);
    assert!(frame.encoded_len() <= MAX_FRAME_LEN);

    kani::cover!(payload_byte == 0, "one-byte payload length");
}
