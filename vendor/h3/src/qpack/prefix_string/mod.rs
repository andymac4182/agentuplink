mod bitwin;
mod decode;
mod encode;

use std::convert::TryInto;
use std::fmt;
use std::num::TryFromIntError;

use bytes::{Buf, BufMut};

pub use self::bitwin::BitWindow;

pub use self::{
    decode::{Error as HuffmanDecodingError, HpackStringDecode},
    encode::Error as HuffmanEncodingError,
};

use crate::qpack::prefix_int::{self, Error as IntegerError};

#[derive(Debug, PartialEq)]
pub enum Error {
    UnexpectedEnd,
    Integer(IntegerError),
    HuffmanDecoding(HuffmanDecodingError),
    HuffmanEncoding(HuffmanEncodingError),
    BufSize(TryFromIntError),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnexpectedEnd => write!(f, "unexpected end"),
            Error::Integer(e) => write!(f, "could not parse integer: {}", e),
            Error::HuffmanDecoding(e) => write!(f, "Huffman decode failed: {:?}", e),
            Error::HuffmanEncoding(e) => write!(f, "Huffman encode failed: {:?}", e),
            Error::BufSize(_) => write!(f, "number in buffer wrong size"),
        }
    }
}

pub fn decode<B: Buf>(size: u8, buf: &mut B) -> Result<Vec<u8>, Error> {
    let (flags, len) = prefix_int::decode(size - 1, buf)?;
    let len: usize = len.try_into()?;
    if buf.remaining() < len {
        return Err(Error::UnexpectedEnd);
    }
    if len == 0 {
        return Ok(Vec::new());
    }

    if flags & 1 == 0 {
        let mut raw = Vec::with_capacity(len);
        raw.put(buf.take(len));
        return Ok(raw);
    }

    if let Some(payload) = buf.chunk().get(..len) {
        let result = decode_huffman(payload);
        // As with copy_to_bytes, consume the entire string even on a decoding error.
        buf.advance(len);
        result
    } else {
        decode_huffman(&buf.copy_to_bytes(len))
    }
}

fn decode_huffman(payload: &[u8]) -> Result<Vec<u8>, Error> {
    // A symbol takes at least five bits. Avoid repeated growth for short
    // values, bounding the initial allocation for long or invalid strings.
    let mut decoded = Vec::with_capacity(payload.len().min(1024) * 8 / 5);
    for byte in payload.hpack_decode() {
        decoded.push(byte?);
    }
    Ok(decoded)
}

pub fn encode<B: BufMut>(size: u8, flags: u8, value: &[u8], buf: &mut B) -> Result<(), Error> {
    let len = encode::encoded_len(value).ok_or(IntegerError::Overflow)?;
    prefix_int::encode(size - 1, flags << 1 | 1, len, buf);
    encode::write_encoded(value, buf);
    Ok(())
}

impl From<HuffmanEncodingError> for Error {
    fn from(error: HuffmanEncodingError) -> Self {
        Error::HuffmanEncoding(error)
    }
}

impl From<IntegerError> for Error {
    fn from(error: IntegerError) -> Self {
        match error {
            IntegerError::UnexpectedEnd => Error::UnexpectedEnd,
            e => Error::Integer(e),
        }
    }
}

impl From<HuffmanDecodingError> for Error {
    fn from(error: HuffmanDecodingError) -> Self {
        Error::HuffmanDecoding(error)
    }
}

impl From<TryFromIntError> for Error {
    fn from(error: TryFromIntError) -> Self {
        Error::BufSize(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use assert_matches::assert_matches;
    use std::io::Cursor;

    #[test]
    fn codec_6() {
        let mut buf = Vec::new();
        encode(6, 0b01, b"name without ref", &mut buf).unwrap();
        let mut read = Cursor::new(&buf);
        assert_eq!(
            &buf,
            &[
                0b0110_1100,
                168,
                116,
                149,
                79,
                6,
                76,
                231,
                181,
                42,
                88,
                89,
                127
            ]
        );
        assert_eq!(decode(6, &mut read).unwrap(), b"name without ref");
    }

    #[test]
    fn codec_8() {
        let mut buf = Vec::new();
        encode(8, 0b01, b"name with ref", &mut buf).unwrap();
        let mut read = Cursor::new(&buf);
        assert_eq!(
            &buf,
            &[0b1000_1010, 168, 116, 149, 79, 6, 76, 234, 88, 89, 127]
        );
        assert_eq!(decode(8, &mut read).unwrap(), b"name with ref");
    }

    #[test]
    fn codec_8_empty() {
        let mut buf = Vec::new();
        encode(8, 0b01, b"", &mut buf).unwrap();
        let mut read = Cursor::new(&buf);
        assert_eq!(&buf, &[0b1000_0000]);
        assert_eq!(decode(8, &mut read).unwrap(), b"");
    }

    #[test]
    fn final_empty_value_never_reads_an_exhausted_chunk() {
        for input in [&[0x00][..], &[0x80][..]] {
            let bytes = crate::buf::BufList::from(bytes::Bytes::from_static(input));
            let mut cursor = bytes.cursor();
            assert!(decode(8, &mut cursor).unwrap().is_empty());
            assert_eq!(cursor.remaining(), 0);
        }
    }

    #[test]
    fn decode_non_huffman() {
        let buf = vec![0b0100_0011, b'b', b'a', b'r'];
        let mut read = Cursor::new(&buf);
        assert_eq!(decode(6, &mut read).unwrap(), b"bar");
    }

    #[test]
    fn decode_across_chunk_boundaries_preserves_next_field() {
        let mut compressed = Vec::new();
        encode(8, 0, b"bar", &mut compressed).unwrap();
        for mut wire in [compressed, vec![3, b'b', b'a', b'r']] {
            wire.push(0x42);
            for split in 0..wire.len() {
                let (first, second) = wire.split_at(split);
                let mut input = first.chain(second);
                assert_eq!(decode(8, &mut input).unwrap(), b"bar");
                assert_eq!(input.remaining(), 1);
                assert_eq!(input.get_u8(), 0x42);
            }
        }
    }

    #[test]
    fn invalid_huffman_padding_consumes_only_declared_string() {
        let mut input = &[0x81, 0x00, 0x42][..];
        assert_matches!(decode(8, &mut input), Err(Error::HuffmanDecoding(_)));
        assert_eq!(input, &[0x42]);
    }

    #[test]
    fn decode_too_short() {
        let buf = vec![0b0100_0011, b'b', b'a'];
        let mut read = Cursor::new(&buf);
        assert_matches!(decode(6, &mut read), Err(Error::UnexpectedEnd));
    }
}
