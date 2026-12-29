use std::collections::VecDeque;
use std::io::IoSlice;

use bytes::{Buf, Bytes};

#[derive(Debug)]
pub(crate) struct BufList<T> {
    bufs: Chunks<T>,
    /// Cached sum of the inner buffers' remaining bytes. This relies on the
    /// `Buf` guarantee that `remaining()` stays stable between calls that
    /// advance the buffer.
    remaining: usize,
}

// Most request streams consume one contiguous chunk before the next read.
// Keep it inline. Once a frame spans chunks, reuse its queue for later reads.
#[derive(Debug)]
enum Chunks<T> {
    Inline(Option<T>),
    Queue(VecDeque<T>),
}

impl<T> Chunks<T> {
    fn push_back(&mut self, buf: T) {
        match self {
            Self::Inline(slot) => {
                if let Some(first) = slot.take() {
                    let mut queue = VecDeque::new();
                    queue.push_back(first);
                    queue.push_back(buf);
                    *self = Self::Queue(queue);
                } else {
                    *slot = Some(buf);
                }
            }
            Self::Queue(queue) => queue.push_back(buf),
        }
    }

    fn get(&self, index: usize) -> Option<&T> {
        match self {
            Self::Inline(slot) if index == 0 => slot.as_ref(),
            Self::Inline(_) => None,
            Self::Queue(queue) => queue.get(index),
        }
    }

    fn front_mut(&mut self) -> Option<&mut T> {
        match self {
            Self::Inline(slot) => slot.as_mut(),
            Self::Queue(queue) => queue.front_mut(),
        }
    }

    fn pop_front(&mut self) -> Option<T> {
        match self {
            Self::Inline(slot) => slot.take(),
            Self::Queue(queue) => queue.pop_front(),
        }
    }

    fn slices(&self) -> (&[T], &[T]) {
        match self {
            Self::Inline(Some(first)) => (std::slice::from_ref(first), &[]),
            Self::Inline(None) => (&[], &[]),
            Self::Queue(queue) => queue.as_slices(),
        }
    }
}

impl<T: Buf> BufList<T> {
    pub(crate) fn new() -> BufList<T> {
        BufList {
            bufs: Chunks::Inline(None),
            remaining: 0,
        }
    }

    #[inline]
    pub(crate) fn push(&mut self, buf: T) {
        debug_assert!(buf.has_remaining());
        self.remaining += buf.remaining();
        self.bufs.push_back(buf);
    }

    pub fn cursor(&self) -> Cursor<'_, T> {
        Cursor {
            buf: self,
            pos_total: 0,
            index: 0,
            pos_front: 0,
        }
    }
}

impl BufList<Bytes> {
    pub fn take_first_chunk(&mut self) -> Option<Bytes> {
        let chunk = self.bufs.pop_front()?;
        self.remaining -= chunk.len();
        Some(chunk)
    }

    pub fn take_chunk(&mut self, max_len: usize) -> Option<Bytes> {
        let front = self.bufs.front_mut()?;
        let chunk = front.split_to(max_len.min(front.len()));
        self.remaining -= chunk.len();
        if front.is_empty() {
            self.bufs.pop_front();
        }
        Some(chunk)
    }

    pub fn push_bytes<T>(&mut self, buf: &mut T)
    where
        T: Buf,
    {
        self.push(buf.copy_to_bytes(buf.remaining()));
    }
}

#[cfg(test)]
impl<T: Buf> From<T> for BufList<T> {
    fn from(b: T) -> Self {
        let mut buf = Self::new();
        buf.push(b);
        buf
    }
}

impl<T: Buf> Buf for BufList<T> {
    #[inline]
    fn remaining(&self) -> usize {
        self.remaining
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        self.bufs.get(0).map(Buf::chunk).unwrap_or_default()
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        assert!(cnt <= self.remaining);
        while cnt > 0 {
            let front = self.bufs.front_mut().expect("remaining bytes");
            let rem = front.remaining();
            let consumed = cnt.min(rem);
            front.advance(consumed);
            self.remaining -= consumed;
            cnt -= consumed;
            if consumed == rem {
                self.bufs.pop_front();
            }
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let mut vecs = 0;
        let (head, tail) = self.bufs.slices();
        for buf in head.iter().chain(tail) {
            vecs += buf.chunks_vectored(&mut dst[vecs..]);
            if vecs == dst.len() {
                break;
            }
        }
        vecs
    }
}

pub struct Cursor<'a, B> {
    buf: &'a BufList<B>,
    pos_total: usize, // position amongst all bytes
    pos_front: usize, // position in the current front buffer
    index: usize,     // current front buffer index
}

impl<'a, B: Buf> Cursor<'a, B> {
    pub fn position(&self) -> usize {
        self.pos_total
    }
}

impl<'a, B: Buf> Buf for Cursor<'a, B> {
    #[inline]
    fn remaining(&self) -> usize {
        self.buf.remaining() - self.pos_total
    }

    #[inline]
    fn chunk(&self) -> &[u8] {
        self.buf
            .bufs
            .get(self.index)
            .map(|front| &front.chunk()[self.pos_front..])
            .unwrap_or_default()
    }

    #[inline]
    fn advance(&mut self, mut cnt: usize) {
        assert!(cnt <= self.buf.remaining() - self.pos_total);
        while cnt > 0 {
            {
                let front = self.buf.bufs.get(self.index).expect("remaining bytes");
                let rem = front.remaining() - self.pos_front;
                if rem > cnt {
                    self.pos_total += cnt;
                    self.pos_front += cnt;
                    return;
                } else {
                    self.pos_total += rem;
                    self.pos_front = 0;
                    cnt -= rem;
                }
            }
            self.index += 1;
        }
    }

    #[inline]
    fn chunks_vectored<'t>(&'t self, dst: &mut [IoSlice<'t>]) -> usize {
        self.buf.chunks_vectored(dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn sequential_reads_stay_inline_and_fragmented_reads_preserve_order() {
        let mut list = BufList::new();
        for _ in 0..4 {
            list.push(Bytes::from_static(b"abc"));
            assert!(matches!(list.bufs, Chunks::Inline(Some(_))));
            assert_eq!(list.take_chunk(1).unwrap().as_ref(), b"a");
            assert_eq!(list.take_first_chunk().unwrap().as_ref(), b"bc");
        }
        list.push(Bytes::from_static(b"ab"));
        list.advance(1);
        list.push(Bytes::from_static(b"cd"));
        list.push(Bytes::from_static(b"ef"));
        assert!(matches!(list.bufs, Chunks::Queue(_)));
        let mut slices = [IoSlice::new(&[]); 3];
        assert_eq!(list.chunks_vectored(&mut slices), 3);
        assert_eq!(&*slices[0], b"b");
        assert_eq!(&*slices[1], b"cd");
        assert_eq!(&*slices[2], b"ef");
        let mut cursor = list.cursor();
        assert_eq!(cursor.copy_to_bytes(5).as_ref(), b"bcdef");
        assert!(cursor.chunk().is_empty());
        assert_eq!(list.remaining(), 5);
        list.advance(4);
        assert_eq!(list.take_first_chunk().unwrap().as_ref(), b"f");
        assert_eq!(list.remaining(), 0);
    }

    #[test]
    fn remaining_tracks_chunk_mutations() {
        let mut buf = BufList::new();
        assert_eq!(buf.remaining(), 0);

        buf.push(Bytes::from_static(b"abc"));
        assert_eq!(buf.remaining(), 3);
        buf.push_bytes(&mut &b"def"[..]);
        buf.push(Bytes::from_static(b"ghi"));
        assert_eq!(buf.remaining(), 9);

        assert_eq!(buf.take_chunk(1).unwrap().as_ref(), b"a");
        assert_eq!(buf.remaining(), 8);
        buf.advance(3);
        assert_eq!(buf.remaining(), 5);
        assert_eq!(buf.take_first_chunk().unwrap().as_ref(), b"ef");
        assert_eq!(buf.remaining(), 3);
        assert_eq!(buf.take_chunk(4).unwrap().as_ref(), b"ghi");
        assert_eq!(buf.remaining(), 0);
        assert!(buf.take_first_chunk().is_none());
    }

    #[test]
    fn cursor_advance() {
        let buf = BufList::from(Bytes::from_static(&[1u8, 2, 3, 4]));
        let mut cur = buf.cursor();
        cur.advance(2);
        assert_eq!(cur.remaining(), 2);
        cur.advance(2);
        assert_eq!(cur.remaining(), 0);
    }
}
