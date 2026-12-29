/// Decode the first integer and its width without consuming partial input.
pub(super) fn decode(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let width = 1 << (first >> 6);
    let tail = input.get(1..width)?;
    let value = tail.iter().fold(u64::from(first & 0x3f), |value, byte| {
        value << 8 | u64::from(*byte)
    });
    Some((value, width))
}

pub(super) fn width(value: u64) -> usize {
    match value {
        0..=0x3f => 1,
        0x40..=0x3fff => 2,
        0x4000..=0x3fff_ffff => 4,
        _ => 8,
    }
}

/// Pack a capsule integer with its width marker.
pub(super) fn encode(value: u64) -> (u64, usize) {
    let width = width(value);
    let word = match width {
        1 => value,
        2 => value | 0x4000,
        4 => value | 0x8000_0000,
        _ => value | 0xc000_0000_0000_0000,
    };
    (word, width)
}
