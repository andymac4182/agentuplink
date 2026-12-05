//! The strict certificate-validity parser `doctor` and the supervisor share.
//!
//! It lived in the binary's `doctor` module until the supervisor loop moved
//! into the library (task row E1-07): the loop reads the device
//! certificate's window with the same rule `doctor` applies, so the rule has
//! one copy.

/// The validity window of one DER certificate as `(notBefore, notAfter)` in
/// unix seconds, or `None` when the strict parser refuses it.
#[must_use]
pub fn validity(der: &[u8]) -> Option<(i64, i64)> {
    certificate_validity(der).ok()
}

/// Parse only the certificate validity sequence needed by the local doctor.
/// The parser is deliberately strict and rejects indefinite-length BER.
fn certificate_validity(der: &[u8]) -> Result<(i64, i64), ()> {
    let mut certificate_offset = 0;
    let certificate = parse_tlv(der, &mut certificate_offset)?;
    if certificate.tag != 0x30 || certificate.end != der.len() {
        return Err(());
    }
    let mut tbs_offset = 0;
    let tbs = parse_tlv(certificate.value, &mut tbs_offset)?;
    if tbs.tag != 0x30 {
        return Err(());
    }
    let mut offset = 0;
    let first = parse_tlv(tbs.value, &mut offset)?;
    if first.tag != 0xa0 {
        // Version is optional; the first field is the serial number in v1.
        offset = 0;
    }
    let serial = parse_tlv(tbs.value, &mut offset)?;
    if serial.tag != 0x02 {
        return Err(());
    }
    let signature = parse_tlv(tbs.value, &mut offset)?;
    if signature.tag != 0x30 {
        return Err(());
    }
    let issuer = parse_tlv(tbs.value, &mut offset)?;
    if issuer.tag != 0x30 {
        return Err(());
    }
    let validity = parse_tlv(tbs.value, &mut offset)?;
    if validity.tag != 0x30 {
        return Err(());
    }
    let mut validity_offset = 0;
    let not_before = parse_tlv(validity.value, &mut validity_offset)?;
    let not_after = parse_tlv(validity.value, &mut validity_offset)?;
    if validity_offset != validity.value.len() {
        return Err(());
    }
    Ok((parse_asn1_time(not_before)?, parse_asn1_time(not_after)?))
}

struct Tlv<'a> {
    tag: u8,
    value: &'a [u8],
    end: usize,
}

fn parse_tlv<'a>(input: &'a [u8], offset: &mut usize) -> Result<Tlv<'a>, ()> {
    let start = *offset;
    let tag = *input.get(*offset).ok_or(())?;
    *offset = (*offset).checked_add(1).ok_or(())?;
    let first_length = *input.get(*offset).ok_or(())?;
    *offset = (*offset).checked_add(1).ok_or(())?;
    let length = if first_length & 0x80 == 0 {
        usize::from(first_length)
    } else {
        let count = usize::from(first_length & 0x7f);
        if count == 0 || count > std::mem::size_of::<usize>() {
            return Err(());
        }
        let end = (*offset).checked_add(count).ok_or(())?;
        let bytes = input.get(*offset..end).ok_or(())?;
        *offset = end;
        let mut length = 0usize;
        for byte in bytes {
            length = length.checked_shl(8).ok_or(())?;
            length = length.checked_add(usize::from(*byte)).ok_or(())?;
        }
        if length < count || length > input.len() {
            return Err(());
        }
        length
    };
    let end = (*offset).checked_add(length).ok_or(())?;
    let value = input.get(*offset..end).ok_or(())?;
    *offset = end;
    if start > end {
        return Err(());
    }
    Ok(Tlv { tag, value, end })
}

fn parse_asn1_time(value: Tlv<'_>) -> Result<i64, ()> {
    let text = value.value;
    let (year, offset) = match value.tag {
        0x17 => {
            if text.len() < 13 {
                return Err(());
            }
            let year = parse_digits(&text[0..2])?;
            (if year < 50 { 2000 + year } else { 1900 + year }, 2)
        }
        0x18 => {
            if text.len() < 15 {
                return Err(());
            }
            (parse_digits(&text[0..4])?, 4)
        }
        _ => return Err(()),
    };
    let month = parse_digits(&text[offset..offset + 2])?;
    let day = parse_digits(&text[offset + 2..offset + 4])?;
    let hour = parse_digits(&text[offset + 4..offset + 6])?;
    let minute = parse_digits(&text[offset + 6..offset + 8])?;
    let second = parse_digits(&text[offset + 8..offset + 10])?;
    let suffix = &text[offset + 10..];
    let zone_offset = parse_time_suffix(suffix)?;
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return Err(());
    }
    let days = days_from_civil(year, month, day)?;
    days.checked_mul(86_400)
        .and_then(|seconds| seconds.checked_add(hour * 3_600))
        .and_then(|seconds| seconds.checked_add(minute * 60))
        .and_then(|seconds| seconds.checked_add(second))
        .and_then(|seconds| seconds.checked_sub(zone_offset))
        .ok_or(())
}

fn parse_time_suffix(suffix: &[u8]) -> Result<i64, ()> {
    if suffix == b"Z" {
        return Ok(0);
    }
    let position = suffix
        .iter()
        .position(|byte| *byte == b'+' || *byte == b'-')
        .ok_or(())?;
    let (fraction, timezone) = suffix.split_at(position);
    let sign = if timezone.first() == Some(&b'+') {
        1i64
    } else {
        -1i64
    };
    let timezone = &timezone[1..];
    if timezone.len() != 4 || !fraction.iter().all(u8::is_ascii_digit) {
        return Err(());
    }
    let hours = parse_digits(&timezone[0..2])?;
    let minutes = parse_digits(&timezone[2..4])?;
    if hours > 23 || minutes > 59 {
        return Err(());
    }
    Ok(sign * (hours * 3_600 + minutes * 60))
}

fn parse_digits(bytes: &[u8]) -> Result<i64, ()> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(());
    }
    bytes.iter().try_fold(0i64, |value, byte| {
        value
            .checked_mul(10)
            .and_then(|value| value.checked_add(i64::from(byte - b'0')))
            .ok_or(())
    })
}

fn days_from_civil(year: i64, month: i64, day: i64) -> Result<i64, ()> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(());
    }
    let adjusted_year = year - if month <= 2 { 1 } else { 0 };
    let era = if adjusted_year >= 0 {
        adjusted_year / 400
    } else {
        (adjusted_year - 399) / 400
    };
    let year_of_era = adjusted_year - era * 400;
    let month_prime = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * month_prime + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era.checked_mul(146_097)
        .and_then(|days| days.checked_add(day_of_era))
        .and_then(|days| days.checked_sub(719_468))
        .ok_or(())
}
