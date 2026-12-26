#![no_std]
//! Shared 9P2000.L byte layout. The two callers choose text handling,
//! message limits, error reporting and which qid types they support.
//! A failed field read leaves the cursor at the start of that field.

extern crate alloc;
use alloc::vec::Vec;
use core::num::TryFromIntError;

/// A qid consists of a type byte, a version and a path.
pub const QID_LEN: usize = 1 + 4 + 8;

/// Cursor over the original message. No internal allocation.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    input: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(input: &'a [u8]) -> Self {
        Self { input, offset: 0 }
    }

    pub fn with_offset(input: &'a [u8], offset: usize) -> Option<Self> {
        (offset <= input.len()).then_some(Self { input, offset })
    }

    pub const fn offset(&self) -> usize {
        self.offset
    }

    pub const fn remaining(&self) -> usize {
        self.input.len() - self.offset
    }

    pub fn raw(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(count)?;
        let bytes = self.input.get(self.offset..end)?;
        self.offset = end;
        Some(bytes)
    }

    pub fn u8(&mut self) -> Option<u8> {
        Some(self.raw(1)?[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.raw(2)?.try_into().ok()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.raw(4)?.try_into().ok()?))
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.raw(8)?.try_into().ok()?))
    }
}

/// Append fields directly to the destination message.
#[derive(Debug)]
pub struct Writer<'a> {
    out: &'a mut Vec<u8>,
}

impl<'a> Writer<'a> {
    pub fn new(out: &'a mut Vec<u8>) -> Self {
        Self { out }
    }
    pub fn len(&self) -> usize {
        self.out.len()
    }
    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    pub fn u8(&mut self, value: u8) {
        self.out.push(value);
    }
    pub fn u16(&mut self, value: u16) {
        self.raw(&value.to_le_bytes());
    }
    pub fn u32(&mut self, value: u32) {
        self.raw(&value.to_le_bytes());
    }
    pub fn u64(&mut self, value: u64) {
        self.raw(&value.to_le_bytes());
    }
    pub fn raw(&mut self, value: &[u8]) {
        self.out.extend_from_slice(value);
    }

    /// Check the byte count before writing even the first byte of a string.
    pub fn string(&mut self, value: &str) -> Result<(), TryFromIntError> {
        self.u16(u16::try_from(value.len())?);
        self.raw(value.as_bytes());
        Ok(())
    }

    pub fn qid(&mut self, kind: u8, version: u32, path: u64) {
        self.u8(kind);
        self.u32(version);
        self.u64(path);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::String;

    #[test]
    fn short_and_overflowing_fields_leave_the_cursor_unchanged() {
        let mut reader = Reader::with_offset(&[1, 2, 3], 1).unwrap();
        assert!(Reader::with_offset(&[], 1).is_none());
        assert_eq!(reader.u32(), None);
        assert_eq!(reader.raw(usize::MAX), None);
        assert_eq!(reader.remaining(), 2);
        assert_eq!(reader.u16(), Some(0x0302));
        assert_eq!(reader.raw(0), Some([].as_slice()));
        assert_eq!(reader.u8(), None);
    }

    #[test]
    fn unaligned_qid_and_counted_utf8_are_little_endian() {
        let mut bytes = Vec::new();
        let mut writer = Writer::new(&mut bytes);
        writer.u8(0x55);
        writer.qid(0x80, 0x44332211, 0x0807060504030201);
        assert_eq!(writer.len(), 1 + QID_LEN);
        writer.string("é").unwrap();
        assert_eq!(
            bytes,
            [
                0x55, 0x80, 0x11, 0x22, 0x33, 0x44, 1, 2, 3, 4, 5, 6, 7, 8, 2, 0, 0xc3, 0xa9
            ]
        );
        let mut reader = Reader::with_offset(&bytes, 1).unwrap();
        assert_eq!(reader.u8(), Some(0x80));
        assert_eq!(reader.u32(), Some(0x44332211));
        assert_eq!(reader.u64(), Some(0x0807060504030201));
        assert_eq!(reader.u16(), Some(2));
        assert_eq!(reader.raw(2), Some("é".as_bytes()));
        assert_eq!(reader.remaining(), 0);
    }

    #[test]
    fn oversized_strings_never_leave_a_partial_field() {
        let mut bytes = Vec::new();
        let mut writer = Writer::new(&mut bytes);
        let mut value = String::from("a").repeat(usize::from(u16::MAX));
        writer.string(&value).unwrap();
        value.push('b');
        assert!(writer.string(&value).is_err());
        assert_eq!(writer.len(), usize::from(u16::MAX) + 2);
        assert_eq!(&bytes[..2], &[255, 255]);
    }
}
