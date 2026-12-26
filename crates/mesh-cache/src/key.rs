//! Compact byte keys for short-lived flight entries and cached rows.
use std::{borrow::Borrow, ops::Deref};

// On 64-bit hosts the tag and length leave this key the size of a Vec.
const INLINE: usize = 22;

/// Binary key with inline space for small names. Borrow a slice for lookups
/// and construct the key only after deciding to publish an entry.
pub struct ByteKey(Storage);

enum Storage {
    Short { len: u8, data: [u8; INLINE] },
    Long(Box<[u8]>),
}

impl From<&[u8]> for ByteKey {
    fn from(key: &[u8]) -> Self {
        if key.len() > INLINE {
            return Self(Storage::Long(key.into()));
        }
        let mut data = [0; INLINE];
        data[..key.len()].copy_from_slice(key);
        Self(Storage::Short {
            len: key.len() as u8,
            data,
        })
    }
}

impl Borrow<[u8]> for ByteKey {
    fn borrow(&self) -> &[u8] {
        self
    }
}

impl Deref for ByteKey {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        match &self.0 {
            Storage::Short { len, data } => &data[..*len as usize],
            Storage::Long(data) => data,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flights::Flights;

    #[test]
    fn binary_keys_remain_exact_across_the_inline_boundary() {
        #[cfg(target_pointer_width = "64")]
        assert!(size_of::<ByteKey>() <= size_of::<Vec<u8>>());
        let table = Flights::<ByteKey, usize>::new(8);
        let payload = vec![0; 4096];
        let mut live = Vec::new();
        for n in [0, 1, INLINE - 1, INLINE, INLINE + 1, 256, 4096] {
            let key = &payload[..n];
            let owned = ByteKey::from(key);
            assert_eq!(&*owned, key);
            assert_eq!(matches!(owned.0, Storage::Short { .. }), n <= INLINE);
            let share = table.join_bytes_at(key, 0).unwrap();
            let next = table.join_bytes_at(key, 0).unwrap();
            assert!(std::ptr::eq(share.state(), next.state()));
            live.push(share);
        }
        for (index, a) in live.iter().enumerate() {
            for b in &live[..index] {
                assert!(!std::ptr::eq(a.state(), b.state()));
            }
        }
    }
}
