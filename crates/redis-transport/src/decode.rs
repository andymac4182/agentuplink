//! Decode complete RESP2 answers into common Rust types.
//!
//! [`Reply`](crate::Reply) keeps its wire buffer alive.  This trait can copy
//! answers into owned types or borrow text and bytes from that reply.  Use
//! [`Reply::value`](crate::Reply::value) and [`Reply::values`](crate::Reply::values)
//! directly when a caller needs to inspect a shape without converting it.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    hash::Hash,
    str::FromStr,
};

use crate::{Error, Value, Values};

/// Convert one complete Redis answer into a Rust value.
///
/// The lifetime is that of the [`Value`] being decoded. Implementations for
/// owned values may ignore it; implementations for `&str`, byte slices,
/// [`Value`] and [`Values`] can retain data from the answer. Conversion errors
/// say that Redis answered, so they never turn an ambiguous mutation into an
/// apparently unsent command.
pub trait Decode<'a>: Sized {
    /// Decode one RESP value.
    fn decode(value: Value<'a>) -> Result<Self, Error>;
}

const TYPE_MISMATCH: &str = "Redis reply does not match the requested type";
const INVALID_UTF8: &str = "Redis reply is not valid UTF-8";
const INVALID_NUMBER: &str = "Redis reply is not a valid number";

#[cold]
#[inline(never)]
fn mismatch() -> Error {
    Error::conversion(TYPE_MISMATCH)
}

#[inline]
fn checked(value: Value<'_>) -> Result<Value<'_>, Error> {
    match value {
        Value::Error(line) => Err(Error::answered(line)),
        value => Ok(value),
    }
}

fn parse_number<T: FromStr>(bytes: &[u8]) -> Result<T, Error> {
    std::str::from_utf8(bytes)
        .map_err(|_| Error::conversion(INVALID_UTF8))?
        .parse()
        .map_err(|_| Error::conversion(INVALID_NUMBER))
}

#[inline]
fn ascii_magnitude(bytes: &[u8]) -> Option<(bool, u128)> {
    let (negative, digits) = match bytes {
        [b'-', digits @ ..] => (true, digits),
        [b'+', ..] => return None,
        _ => (false, bytes),
    };
    if digits.is_empty() {
        return None;
    }
    let mut number = 0_u128;
    for &byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        number = number
            .checked_mul(10)?
            .checked_add(u128::from(byte - b'0'))?;
    }
    Some((negative, number))
}

#[inline]
fn parse_signed<T>(bytes: &[u8]) -> Result<T, Error>
where
    T: FromStr + TryFrom<i128>,
{
    let Some((negative, magnitude)) = ascii_magnitude(bytes) else {
        return parse_number(bytes);
    };
    let number = if negative {
        let minimum = (i128::MAX as u128) + 1;
        if magnitude > minimum {
            return parse_number(bytes);
        }
        if magnitude == minimum {
            i128::MIN
        } else {
            -(magnitude as i128)
        }
    } else {
        let Ok(number) = i128::try_from(magnitude) else {
            return parse_number(bytes);
        };
        number
    };
    match T::try_from(number) {
        Ok(number) => Ok(number),
        Err(_) => parse_number(bytes),
    }
}

#[inline]
fn parse_unsigned<T>(bytes: &[u8]) -> Result<T, Error>
where
    T: FromStr + TryFrom<u128>,
{
    let Some((negative, magnitude)) = ascii_magnitude(bytes) else {
        return parse_number(bytes);
    };
    if negative {
        return parse_number(bytes);
    }
    match T::try_from(magnitude) {
        Ok(number) => Ok(number),
        Err(_) => parse_number(bytes),
    }
}

fn array(value: Value<'_>) -> Result<Values<'_>, Error> {
    match checked(value)? {
        Value::Array(values) => Ok(values),
        _ => Err(mismatch()),
    }
}

fn byte(value: Value<'_>) -> Result<u8, Error> {
    match checked(value)? {
        Value::Integer(number) => u8::try_from(number).map_err(|_| mismatch()),
        Value::Bulk(bytes) | Value::Status(bytes) => parse_unsigned(bytes),
        _ => Err(mismatch()),
    }
}

impl<'a> Decode<'a> for Value<'a> {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        Ok(value)
    }
}

impl<'a> Decode<'a> for Values<'a> {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        array(value)
    }
}

impl<'a> Decode<'a> for &'a [u8] {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        match checked(value)? {
            Value::Status(bytes) | Value::Bulk(bytes) => Ok(bytes),
            _ => Err(mismatch()),
        }
    }
}

impl<'a> Decode<'a> for &'a str {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        std::str::from_utf8(<&[u8]>::decode(value)?).map_err(|_| Error::conversion(INVALID_UTF8))
    }
}

impl<'a> Decode<'a> for String {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        match checked(value)? {
            Value::Status(bytes) | Value::Bulk(bytes) => std::str::from_utf8(bytes)
                .map(str::to_owned)
                .map_err(|_| Error::conversion(INVALID_UTF8)),
            Value::Integer(number) => Ok(number.to_string()),
            _ => Err(mismatch()),
        }
    }
}

impl<'a> Decode<'a> for Vec<u8> {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        match checked(value)? {
            Value::Status(bytes) | Value::Bulk(bytes) => Ok(bytes.to_vec()),
            Value::Array(values) => values.map(byte).collect(),
            _ => Err(mismatch()),
        }
    }
}

macro_rules! decode_signed {
    ($($number:ty),+ $(,)?) => {
        $(
            impl<'a> Decode<'a> for $number {
                #[inline]
                fn decode(value: Value<'a>) -> Result<Self, Error> {
                    match checked(value)? {
                        Value::Integer(number) => {
                            <$number>::try_from(number).map_err(|_| mismatch())
                        }
                        Value::Status(bytes) | Value::Bulk(bytes) => parse_signed(bytes),
                        _ => Err(mismatch()),
                    }
                }
            }
        )+
    };
}

macro_rules! decode_unsigned {
    ($($number:ty),+ $(,)?) => {
        $(
            impl<'a> Decode<'a> for $number {
                #[inline]
                fn decode(value: Value<'a>) -> Result<Self, Error> {
                    match checked(value)? {
                        Value::Integer(number) => {
                            <$number>::try_from(number).map_err(|_| mismatch())
                        }
                        Value::Status(bytes) | Value::Bulk(bytes) => parse_unsigned(bytes),
                        _ => Err(mismatch()),
                    }
                }
            }
        )+
    };
}

decode_signed!(i8, i16, i32, i64, i128, isize);
decode_unsigned!(u16, u32, u64, u128, usize);

impl<'a> Decode<'a> for bool {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        match checked(value)? {
            Value::Null | Value::NullArray => Ok(false),
            Value::Integer(number) => Ok(number != 0),
            Value::Status(b"OK") => Ok(true),
            Value::Status(b"1") | Value::Bulk(b"1") => Ok(true),
            Value::Status(b"0") | Value::Bulk(b"0") => Ok(false),
            _ => Err(mismatch()),
        }
    }
}

impl<'a, T: Decode<'a>> Decode<'a> for Option<T> {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        match value {
            Value::Null | Value::NullArray => Ok(None),
            value => T::decode(value).map(Some),
        }
    }
}

impl<'a, T: Decode<'a>> Decode<'a> for Vec<T> {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        array(value)?.map(T::decode).collect()
    }
}

impl<'a, T: Decode<'a> + Ord> Decode<'a> for BTreeSet<T> {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        match checked(value)? {
            Value::Null | Value::NullArray => Ok(Self::new()),
            Value::Array(values) => values.map(T::decode).collect(),
            _ => Err(mismatch()),
        }
    }
}

impl<'a, K, V> Decode<'a> for HashMap<K, V>
where
    K: Decode<'a> + Eq + Hash,
    V: Decode<'a>,
{
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        let values = match checked(value)? {
            Value::Null | Value::NullArray => return Ok(Self::new()),
            Value::Array(values) => values,
            _ => return Err(mismatch()),
        };
        if values.len() % 2 != 0 {
            return Err(mismatch());
        }
        let mut values = values;
        let mut map = Self::with_capacity(values.len() / 2);
        while let Some(key) = values.next() {
            let value = values.next().ok_or_else(mismatch)?;
            map.insert(K::decode(key)?, V::decode(value)?);
        }
        Ok(map)
    }
}

impl<'a, K, V> Decode<'a> for BTreeMap<K, V>
where
    K: Decode<'a> + Ord,
    V: Decode<'a>,
{
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        let values = match checked(value)? {
            Value::Null | Value::NullArray => return Ok(Self::new()),
            Value::Array(values) => values,
            _ => return Err(mismatch()),
        };
        if values.len() % 2 != 0 {
            return Err(mismatch());
        }
        let mut values = values;
        let mut map = Self::new();
        while let Some(key) = values.next() {
            let value = values.next().ok_or_else(mismatch)?;
            map.insert(K::decode(key)?, V::decode(value)?);
        }
        Ok(map)
    }
}

impl<'a> Decode<'a> for () {
    #[inline]
    fn decode(value: Value<'a>) -> Result<Self, Error> {
        match value {
            Value::Error(line) => Err(Error::answered(line)),
            _ => Ok(()),
        }
    }
}

macro_rules! decode_tuple {
    ($length:expr; $($type:ident),+ $(,)?) => {
        impl<'a, $($type: Decode<'a>),+> Decode<'a> for ($($type,)+) {
            fn decode(value: Value<'a>) -> Result<Self, Error> {
                let values = array(value)?;
                if values.len() != $length {
                    return Err(mismatch());
                }
                let mut values = values;
                Ok(($(
                    $type::decode(values.next().ok_or_else(mismatch)?)?,
                )+))
            }
        }
    };
}

decode_tuple!(1; A);
decode_tuple!(2; A, B);
decode_tuple!(3; A, B, C);
decode_tuple!(4; A, B, C, D);
decode_tuple!(5; A, B, C, D, E);
decode_tuple!(6; A, B, C, D, E, F);
decode_tuple!(7; A, B, C, D, E, F, G);
decode_tuple!(8; A, B, C, D, E, F, G, H);

#[cfg(test)]
mod tests {
    use super::*;

    fn array<'a>(bytes: &'a [u8], count: usize) -> Value<'a> {
        Value::Array(Values::new(bytes, count))
    }

    #[test]
    fn decodes_borrowed_owned_and_nested_values() {
        assert_eq!(<&str>::decode(Value::Bulk(b"hello")).unwrap(), "hello");
        assert_eq!(String::decode(Value::Integer(42)).unwrap(), "42");
        assert_eq!(
            Vec::<u8>::decode(Value::Bulk(b"a\0b")).unwrap(),
            b"a\0b".to_vec()
        );
        assert_eq!(usize::decode(Value::Bulk(b"42")).unwrap(), 42);
        assert!(bool::decode(Value::Status(b"OK")).unwrap());
        assert_eq!(Option::<String>::decode(Value::Null).unwrap(), None);

        let fields = array(b"$3\r\none\r\n$3\r\ntwo\r\n", 2);
        assert_eq!(
            Vec::<String>::decode(fields).unwrap(),
            vec!["one".to_owned(), "two".to_owned()]
        );

        let pair = array(b":7\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n", 2);
        let decoded = <(u64, Vec<String>)>::decode(pair).unwrap();
        assert_eq!(decoded, (7, vec!["a".to_owned(), "b".to_owned()]));

        let map = array(b"$1\r\na\r\n$1\r\n1\r\n$1\r\nb\r\n$1\r\n2\r\n", 4);
        let decoded = HashMap::<String, String>::decode(map).unwrap();
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded["a"], "1");
        assert_eq!(decoded["b"], "2");
    }

    #[test]
    fn conversion_failures_remain_answered_and_are_typed() {
        let error = usize::decode(Value::Integer(-1)).unwrap_err();
        assert!(error.is_conversion_error());
        assert_eq!(error.stage(), crate::Stage::Reply);
        assert_eq!(error.sent(), crate::Sent::Answered);

        let error = <(String, String)>::decode(array(b"$1\r\nx\r\n", 1)).unwrap_err();
        assert!(error.is_conversion_error());
    }

    #[test]
    fn integer_fast_path_keeps_utf8_and_number_errors_distinct() {
        assert_eq!(
            i64::decode(Value::Bulk(b"-9223372036854775808")).unwrap(),
            i64::MIN
        );
        assert_eq!(
            u64::decode(Value::Bulk(b"18446744073709551615")).unwrap(),
            u64::MAX
        );

        let invalid_utf8 = u32::decode(Value::Bulk(b"\xff")).unwrap_err();
        assert!(invalid_utf8.to_string().starts_with(INVALID_UTF8));

        for bytes in [
            b"word".as_slice(),
            b"256",
            b"340282366920938463463374607431768211456",
        ] {
            let invalid_number = i8::decode(Value::Bulk(bytes)).unwrap_err();
            assert!(invalid_number.to_string().starts_with(INVALID_NUMBER));
        }
    }

    #[test]
    fn nested_server_error_is_a_server_answer() {
        let error = String::decode(Value::Error(crate::error::ErrorLine::new(b"WRONGTYPE key")))
            .unwrap_err();
        assert!(!error.is_conversion_error());
        assert_eq!(
            error.server().and_then(|error| error.code()),
            Some("WRONGTYPE")
        );
        assert_eq!(error.sent(), crate::Sent::Answered);
    }
}
