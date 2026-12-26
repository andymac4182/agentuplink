//! Collect a complete body from bounded data frames, independently of HTTP.

use crate::LimitExceeded;
use bytes::{Buf, BufMut, Bytes};
use std::{fmt, ops::Deref};

/// A unique slice can still pin its entire parent. A boxed slice ensures
/// the retained allocation matches the bytes accounted for by the caller.
pub(crate) fn detach(bytes: Bytes) -> Vec<u8> {
    Vec::from(bytes).into_boxed_slice().into_vec()
}

enum Buffer {
    Single(Bytes),
    Owned(Vec<u8>),
}

/// A body collected under a cumulative byte limit. The caller checks headers,
/// status, trailers and a clean end of stream before exposing any contents.
pub struct BoundedBody {
    maximum: usize,
    buffer: Buffer,
}

impl BoundedBody {
    /// No space is allocated up front, even for a large maximum.
    pub fn new(maximum: usize) -> Self {
        Self {
            maximum,
            buffer: Buffer::Single(Bytes::new()),
        }
    }

    /// Keep the first nonempty frame until another arrives. Use this only
    /// when holding its backing storage until EOF is safe.
    pub fn push(&mut self, chunk: Bytes) -> Result<(), LimitExceeded> {
        self.append(chunk, false)
    }

    /// Release each input's owner before the caller polls for more data.
    /// An unshared, exact-size allocation can be taken over without copying.
    /// Use this for frames that may hold flow credit or a much larger buffer.
    pub fn push_detached(&mut self, chunk: Bytes) -> Result<(), LimitExceeded> {
        self.append(chunk, true)
    }

    /// Check a whole transport frame before consuming any of its segments.
    /// No view backed by the transport survives this call.
    pub fn push_detached_buf(&mut self, chunk: impl Buf) -> Result<(), LimitExceeded> {
        self.append(chunk, true)
    }

    fn append(&mut self, mut chunk: impl Buf, release: bool) -> Result<(), LimitExceeded> {
        let incoming = chunk.remaining();
        if incoming == 0 {
            return Ok(());
        }
        let len = self.len();
        if incoming > self.maximum - len {
            return Err(LimitExceeded::Body {
                observed: len.saturating_add(incoming),
                maximum: self.maximum,
            });
        }
        let required = len + incoming;
        match &mut self.buffer {
            Buffer::Single(first) if first.is_empty() => {
                let chunk = chunk.copy_to_bytes(incoming);
                self.buffer = if release {
                    Buffer::Owned(detach(chunk))
                } else {
                    Buffer::Single(chunk)
                };
            }
            Buffer::Single(first) => {
                let mut joined = Vec::with_capacity(required);
                joined.extend_from_slice(first);
                joined.put(chunk);
                self.buffer = Buffer::Owned(joined);
            }
            Buffer::Owned(joined) => {
                if required > joined.capacity() {
                    let grown = joined.capacity().saturating_mul(2).min(self.maximum);
                    joined.reserve_exact(required.max(grown) - len);
                }
                joined.put(chunk);
            }
        }
        Ok(())
    }

    /// Return an independent vector, reusing already collected storage.
    pub fn into_vec(self) -> Vec<u8> {
        match self.buffer {
            Buffer::Single(bytes) => detach(bytes),
            Buffer::Owned(bytes) => bytes,
        }
    }
}

impl Deref for BoundedBody {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match &self.buffer {
            Buffer::Single(bytes) => bytes,
            Buffer::Owned(bytes) => bytes,
        }
    }
}

impl fmt::Debug for BoundedBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundedBody")
            .field("len", &self.len())
            .field("maximum", &self.maximum)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_single_owned_reply_can_be_taken_without_another_allocation() {
        let input = Bytes::from(vec![3; 4096]);
        let ptr = input.as_ptr();
        let mut body = BoundedBody::new(4096);
        body.push(input).unwrap();
        let output = body.into_vec();
        assert_eq!(output.as_ptr(), ptr);
        assert_eq!(output.len(), 4096);
        let large = Bytes::from(vec![9; 65536]);
        let mut short = BoundedBody::new(2);
        short.push(large.slice(30..32)).unwrap();
        drop(large);
        let output = short.into_vec();
        assert_eq!(output.capacity(), 2);
        assert_eq!(output, [9, 9]);
    }

    #[test]
    fn fragmented_probe_checks_the_limit_before_consuming_the_frame() {
        let mut body = BoundedBody::new(5);
        body.push_detached_buf(Bytes::from_static(b"a")).unwrap();
        let mut chunk = Bytes::from_static(b"ab").chain(Bytes::from_static(b"cde"));
        assert!(body.push_detached_buf(&mut chunk).is_err());
        assert_eq!(chunk.remaining(), 5);
        chunk.advance(1);
        body.push_detached_buf(chunk).unwrap();
        assert_eq!(body.into_vec(), b"abcde");
    }

    #[test]
    fn first_nonempty_chunk_is_reused_and_limits_apply_before_appending() {
        let bytes = Bytes::from(vec![1, 2, 3]);
        let mut body = BoundedBody::new(5);
        body.push(Bytes::new()).unwrap();
        body.push(bytes.clone()).unwrap();
        body.push(Bytes::new()).unwrap();
        assert_eq!(body.as_ptr(), bytes.as_ptr());
        body.push(Bytes::from_static(&[4])).unwrap();
        body.push(Bytes::from_static(&[5])).unwrap();
        assert_eq!(
            body.push(bytes),
            Err(LimitExceeded::Body {
                observed: 8,
                maximum: 5
            })
        );
        assert_eq!(body.into_vec(), [1, 2, 3, 4, 5]);
        let mut empty = BoundedBody::new(0);
        empty.push_detached(Bytes::new()).unwrap();
        assert!(empty.push_detached(Bytes::from_static(b"x")).is_err());
        assert!(empty.is_empty());
    }

    #[test]
    fn detached_input_reuses_exact_storage_and_releases_shared_or_oversized_backing() {
        let bytes = Bytes::from(vec![7; 32]);
        let ptr = bytes.as_ptr();
        let mut body = BoundedBody::new(32);
        body.push_detached(bytes).unwrap();
        assert_eq!(body.as_ptr(), ptr);

        let large = Bytes::from(vec![42; 65536]);
        let mut shared = BoundedBody::new(8);
        shared.push_detached(large.slice(7..10)).unwrap();
        assert!(large.is_unique());
        shared.push_detached(large.slice(10..15)).unwrap();
        assert!(large.is_unique());
        assert_eq!(shared.into_vec(), [42; 8]);

        let mut small = BoundedBody::new(3);
        let tail = large.slice(65533..);
        drop(large);
        small.push_detached(tail).unwrap();
        let bytes = small.into_vec();
        assert_eq!(bytes, [42; 3]);
        assert_eq!(bytes.capacity(), 3);
    }
}
