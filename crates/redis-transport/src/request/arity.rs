//! In-place encoding of the last command's array count.

pub(super) fn digits(number: usize) -> usize {
    number.checked_ilog10().unwrap_or(0) as usize + 1
}

pub(super) fn count_update(previous_digits: usize, arguments: usize) -> (usize, usize) {
    let width = digits(arguments);
    (width, width.saturating_sub(previous_digits))
}

/// Finish a reserved array header and return its count width. The caller
/// preserves the previous width when rechecking a command's length or cloning
/// it. Adding arguments can increase the width, and never decreases it.
pub(super) fn finish_count(
    bytes: &mut Vec<u8>,
    head: usize,
    previous_digits: usize,
    arguments: usize,
) -> usize {
    if arguments < 10 {
        bytes[head + 1] = b'0' + arguments as u8;
        return 1;
    }
    let (width, extra) = count_update(previous_digits, arguments);
    if extra != 0 {
        let body = head + 1 + previous_digits;
        let end = bytes.len();
        bytes.resize(end + extra, 0);
        bytes.copy_within(body..end, body + extra);
    }
    let mut rest = arguments;
    for digit in bytes[head + 1..head + 1 + width].iter_mut().rev() {
        *digit = b'0' + (rest % 10) as u8;
        rest /= 10;
    }
    width
}
