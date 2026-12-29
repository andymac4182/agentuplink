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
extern crate alloc;
extern crate core;

#[path = "../../../crates/ninep-wire/src/lib.rs"]
mod ninep_wire;

use ninep_wire::{Reader, Writer};

#[kani::proof]
#[kani::unwind(1)]
fn raw_read_keeps_cursor_in_bounds_or_unchanged() {
    let input: [u8; 4] = kani::any();
    let start: u8 = kani::any();
    kani::assume(start <= input.len() as u8);
    let count: usize = kani::any();

    let mut reader = Reader::with_offset(&input, usize::from(start)).expect("bounded offset");
    let before = reader.offset();
    let remaining_before = reader.remaining();
    let result = reader.raw(count);

    if result.is_some() {
        assert!(reader.offset() >= before);
        assert!(reader.offset() <= input.len());
        assert_eq!(reader.remaining(), input.len() - reader.offset());
        assert_eq!(reader.offset() - before, count);
    } else {
        assert_eq!(reader.offset(), before);
        assert_eq!(reader.remaining(), remaining_before);
    }

    kani::cover!(result.is_some(), "bounded raw read succeeds");
}

#[kani::proof]
#[kani::unwind(8)]
fn u32_writer_and_reader_round_trip_all_values() {
    let value: u32 = kani::any();
    let mut bytes = Vec::new();
    Writer::new(&mut bytes).u32(value);

    assert_eq!(bytes.len(), 4);
    assert_eq!(bytes[0], value as u8);
    assert_eq!(bytes[1], (value >> 8) as u8);
    assert_eq!(bytes[2], (value >> 16) as u8);
    assert_eq!(bytes[3], (value >> 24) as u8);

    let mut reader = Reader::new(&bytes);
    assert_eq!(reader.u32(), Some(value));
    assert_eq!(reader.offset(), 4);
    assert_eq!(reader.remaining(), 0);

    kani::cover!(value == 0x4433_2211, "distinct little endian bytes");
}
