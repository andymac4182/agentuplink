//! HTTP forwarding headers, bounded body collection and peer byte accounting.
//!
//! A transport chooses the limits, owns the connection counter and sets one
//! deadline for the whole send. This crate has no socket or routing policy.

mod collector;
mod headers;
pub use collector::BoundedBody;
pub use headers::strip_connection_headers;

use bytes::{Buf, Bytes};
use std::fmt;
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

/// A logical body. Owned buffers may carry a reservation via `Bytes::from_owner`.
pub enum Body<'a> {
    Borrowed(&'a [u8]),
    Owned(Bytes),
}

impl Body<'_> {
    /// Yield one bounded frame at a time. An owned frame shares its backing
    /// allocation, so send it before advancing and do not queue slices of it.
    /// Borrowed input is copied one frame at a time, never all at once.
    ///
    /// # Panics
    /// Panics if the configured maximum is zero.
    pub fn chunks(mut self, maximum: usize) -> impl Iterator<Item = Bytes> {
        assert!(maximum != 0);
        std::iter::from_fn(move || match &mut self {
            Self::Owned(bytes) if !bytes.is_empty() => {
                Some(bytes.split_to(maximum.min(bytes.len())))
            }
            Self::Borrowed(bytes) if !bytes.is_empty() => {
                let (chunk, rest) = bytes.split_at(maximum.min(bytes.len()));
                *bytes = rest;
                Some(Bytes::copy_from_slice(chunk))
            }
            _ => None,
        })
    }
}

/// An attempted reservation exceeded one of the configured byte limits.
#[derive(Debug, PartialEq, Eq)]
pub enum LimitExceeded {
    Chunk { observed: usize, maximum: usize },
    Body { observed: usize, maximum: usize },
}

/// A transport-owned limit shared across multiple connections.
///
/// Reserve all requested bytes or leave the limit unchanged. On success
/// the body calls release once, when the last owner drops its charge.
/// Both operations must be synchronous, nonblocking and panic-free.
pub trait SharedByteLimit: fmt::Debug + Send + Sync {
    /// Admit a positive byte count, rolling back any partial reservation.
    fn reserve(&self, bytes: usize) -> Result<(), LimitExceeded>;
    /// Release a previously admitted count and notify waiting operations.
    fn release(&self, bytes: usize);
}

/// Opaque handle to a transport's byte policy. Only body charges can release
/// the bytes reserved through this handle.
#[derive(Clone, Debug)]
pub struct SharedByteBudget(Arc<dyn SharedByteLimit>);

impl SharedByteBudget {
    /// Attach a transport-owned limit without exposing its counters.
    pub fn new(limit: impl SharedByteLimit + 'static) -> Self {
        Self::from_arc(Arc::new(limit))
    }

    /// Reuse an existing transport-owned limit across stream budgets.
    pub fn from_arc(limit: Arc<dyn SharedByteLimit>) -> Self {
        Self(limit)
    }
}

/// In-flight bytes on one stream and its shared connection.
#[derive(Debug)]
pub struct BodyBudget {
    direction_closed: AtomicBool,
    stream: AtomicUsize,
    connection: Arc<AtomicUsize>,
    max_stream: usize,
    max_connection: usize,
    max_chunk: usize,
    shared: Option<SharedByteBudget>,
}

/// One of the two directions sharing a body budget. Retained charges can
/// outlive both directions without keeping a transport stream open.
#[must_use]
pub struct BodyDirection(Arc<BodyBudget>);

impl BodyDirection {
    /// Create exactly two non-cloneable directions over one new budget.
    pub fn pair(
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
    ) -> (Self, Self) {
        let budget = BodyBudget::new(connection, max_stream, max_connection, max_chunk);
        (Self(budget.clone()), Self(budget))
    }

    /// Create exactly two directions over one body budget that also reserves
    /// each byte against the supplied shared peer and global limits.
    pub fn pair_with_shared_bytes(
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
        shared: Option<SharedByteBudget>,
    ) -> (Self, Self) {
        let budget = BodyBudget::new_with_shared_bytes(
            connection,
            max_stream,
            max_connection,
            max_chunk,
            shared,
        );
        (Self(budget.clone()), Self(budget))
    }

    pub fn budget(&self) -> &Arc<BodyBudget> {
        &self.0
    }

    /// Consume this direction. Exactly the second finish returns true.
    #[must_use]
    pub fn finish(self) -> bool {
        self.0.direction_closed.swap(true, Ordering::AcqRel)
    }
}

impl BodyBudget {
    /// Use the same counter for every stream on a connection.
    pub fn new(
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
    ) -> Arc<Self> {
        Self::new_with_shared_bytes(connection, max_stream, max_connection, max_chunk, None)
    }

    /// Use the same connection counter and shared byte limits for every
    /// stream on a connection.
    pub fn new_with_shared_bytes(
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
        shared: Option<SharedByteBudget>,
    ) -> Arc<Self> {
        Arc::new(Self {
            direction_closed: AtomicBool::new(false),
            stream: AtomicUsize::new(0),
            connection,
            max_stream,
            max_connection,
            max_chunk,
            shared,
        })
    }

    pub fn max_chunk_bytes(&self) -> usize {
        self.max_chunk
    }

    /// Leave space for an incoming frame when a full-duplex transfer is
    /// sharing the last chunk of connection credit. This is only a sizing
    /// hint. Each direction still reserves every byte atomically.
    pub fn outbound_chunk_bytes(&self) -> usize {
        let remaining = self.max_connection.saturating_sub(self.connection_bytes());
        if self.max_chunk > 1
            && self.max_connection / 2 >= self.max_chunk
            && remaining < self.max_chunk.saturating_mul(2)
        {
            self.max_chunk / 2
        } else {
            self.max_chunk
        }
    }

    pub fn stream_bytes(&self) -> usize {
        self.stream.load(Ordering::Acquire)
    }

    pub fn connection_bytes(&self) -> usize {
        self.connection.load(Ordering::Acquire)
    }

    /// Reserve the full input before copying any segmented data. Clones
    /// share one reservation. Empty frames need no accounting metadata.
    pub fn receive(self: &Arc<Self>, input: impl Buf) -> Result<Chunk, LimitExceeded> {
        self.receive_owned(input).map(ReceivedChunk::into_shared)
    }

    /// Receive one frame with the reservation stored inline until handoff.
    /// As with [`Self::receive`], reserve before consuming any input.
    pub fn receive_owned(
        self: &Arc<Self>,
        mut input: impl Buf,
    ) -> Result<ReceivedChunk, LimitExceeded> {
        let length = input.remaining();
        if length == 0 {
            return Ok(ReceivedChunk {
                bytes: Bytes::new(),
                charge: None,
            });
        }
        let charge = self.reserve(length)?;
        // A short QUIC view can own an entire packet slab. Keep only the
        // bytes charged here, reusing an exact, uniquely owned allocation.
        let bytes = collector::detach(input.copy_to_bytes(length));
        Ok(ReceivedChunk {
            bytes: Bytes::from(bytes),
            charge: Some(charge),
        })
    }

    /// Reserve before handing a frame to the transport. If connection
    /// capacity runs out, release the stream reservation before returning.
    pub fn reserve(self: &Arc<Self>, length: usize) -> Result<BodyCharge, LimitExceeded> {
        if length > self.max_chunk {
            return Err(LimitExceeded::Chunk {
                observed: length,
                maximum: self.max_chunk,
            });
        }
        reserve_counter(&self.stream, length, self.max_stream)?;
        if let Err(error) = reserve_counter(&self.connection, length, self.max_connection) {
            self.stream.fetch_sub(length, Ordering::AcqRel);
            return Err(error);
        }
        if length != 0
            && let Some(shared) = &self.shared
            && let Err(error) = shared.0.reserve(length)
        {
            self.connection.fetch_sub(length, Ordering::AcqRel);
            self.stream.fetch_sub(length, Ordering::AcqRel);
            return Err(error);
        }
        Ok(BodyCharge {
            budget: self.clone(),
            length,
        })
    }

    /// Reserve an outbound buffer until the final `Bytes` owner is dropped.
    ///
    /// Transports that copy or retain a `Bytes` after accepting it must send
    /// this value instead of releasing the reservation when their write call
    /// returns.
    pub fn reserve_bytes(self: &Arc<Self>, bytes: Bytes) -> Result<Bytes, LimitExceeded> {
        if bytes.is_empty() {
            return Ok(bytes);
        }
        let charge = self.reserve(bytes.len())?;
        Ok(Bytes::from_owner(ChargedBytes {
            bytes,
            _charge: charge,
        }))
    }
}

struct ChargedBytes {
    bytes: Bytes,
    _charge: BodyCharge,
}

impl AsRef<[u8]> for ChargedBytes {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A single-owner receive buffer. Both budgets stay charged while it is
/// held, without allocating a shared reservation for an immediate handoff.
pub struct ReceivedChunk {
    bytes: Bytes,
    charge: Option<BodyCharge>,
}

impl ReceivedChunk {
    /// Release the transport reservation. The caller assumes accounting
    /// responsibility for the returned bytes, as with [`Chunk::into_bytes`].
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.bytes
    }

    /// Keep the reservation until the last clone is dropped.
    #[must_use]
    pub fn into_shared(self) -> Chunk {
        Chunk {
            bytes: self.bytes,
            _charge: self.charge.map(Arc::new),
        }
    }
}

impl AsRef<[u8]> for ReceivedChunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

/// A bounded frame, with a shared reservation when received from a peer.
/// Debug output intentionally excludes the payload.
#[derive(Clone)]
pub struct Chunk {
    bytes: Bytes,
    _charge: Option<Arc<BodyCharge>>,
}

impl Chunk {
    /// Wrap application output. A send reserves it against the actual stream.
    pub fn outbound(bytes: Bytes, maximum: usize) -> Result<Self, LimitExceeded> {
        if bytes.len() > maximum {
            return Err(LimitExceeded::Chunk {
                observed: bytes.len(),
                maximum,
            });
        }
        Ok(Self {
            bytes,
            _charge: None,
        })
    }

    /// The caller assumes accounting responsibility for the returned bytes.
    pub fn into_bytes(self) -> Bytes {
        self.bytes
    }
}

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

impl std::fmt::Debug for Chunk {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PeerBodyChunk")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl PartialEq for Chunk {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for Chunk {}

/// Releases both byte counters when a write ends or its last received
/// chunk is dropped. Retaining one budget keeps both counters alive.
#[must_use]
#[derive(Debug)]
pub struct BodyCharge {
    budget: Arc<BodyBudget>,
    length: usize,
}

impl Drop for BodyCharge {
    fn drop(&mut self) {
        self.budget.stream.fetch_sub(self.length, Ordering::AcqRel);
        self.budget
            .connection
            .fetch_sub(self.length, Ordering::AcqRel);
        if self.length != 0
            && let Some(shared) = &self.budget.shared
        {
            shared.0.release(self.length);
        }
    }
}

fn reserve_counter(
    counter: &AtomicUsize,
    length: usize,
    maximum: usize,
) -> Result<(), LimitExceeded> {
    mesh_cache::budget::try_reserve_acq_rel(counter, length, maximum).map_err(|used| {
        LimitExceeded::Body {
            observed: used.saturating_add(length),
            maximum,
        }
    })
}

#[cfg(test)]
mod budget_checks;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owned_receive_keeps_both_reservations_until_handoff_or_drop() {
        let budget = BodyBudget::new(Arc::default(), 4, 4, 4);
        let data = Bytes::from(vec![7; 4]);
        let start = data.as_ptr();
        let received = budget.receive_owned(data).unwrap();
        assert_eq!(received.as_ref(), &[7; 4]);
        assert_eq!(budget.stream_bytes(), 4);
        assert_eq!(budget.connection_bytes(), 4);
        assert!(budget.reserve(1).is_err());
        let bytes = received.into_bytes();
        assert_eq!(bytes.as_ptr(), start);
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(budget.connection_bytes(), 0);

        let parent = Bytes::from(vec![5; 65536]);
        let short = budget.receive_owned(parent.slice(100..102)).unwrap();
        assert!(parent.is_unique());
        assert_eq!(short.as_ref(), &[5; 2]);
        drop(short);
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(budget.connection_bytes(), 0);
        assert_eq!(bytes.as_ref(), &[7; 4]);
    }

    #[test]
    fn reserved_outbound_bytes_keep_the_charge_until_the_last_clone_drops() {
        let budget = BodyBudget::new(Arc::default(), 8, 8, 8);
        let reserved = budget.reserve_bytes(Bytes::from_static(b"buffer")).unwrap();
        let retained = reserved.clone();

        assert_eq!(reserved.as_ref(), b"buffer");
        assert_eq!(budget.stream_bytes(), 6);
        assert_eq!(budget.connection_bytes(), 6);
        drop(reserved);
        assert_eq!(budget.stream_bytes(), 6);
        assert_eq!(budget.connection_bytes(), 6);

        drop(retained);
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn owned_receive_refuses_before_copy_and_rolls_back_connection_pressure() {
        let counter = Arc::default();
        let a = BodyBudget::new(Arc::clone(&counter), 4, 4, 4);
        let b = BodyBudget::new(counter, 4, 4, 4);
        let held = a.receive(Bytes::from_static(b"x")).unwrap();
        let mut input = Bytes::from_static(b"ab").chain(Bytes::from_static(b"cd"));
        assert!(matches!(
            b.receive_owned(&mut input),
            Err(LimitExceeded::Body {
                observed: 5,
                maximum: 4
            })
        ));
        assert_eq!(input.remaining(), 4);
        assert_eq!(b.stream_bytes(), 0);
        assert_eq!(b.connection_bytes(), 1);
        drop(held);
        let mut large = Bytes::from_static(b"abcde");
        assert!(matches!(
            b.receive_owned(&mut large),
            Err(LimitExceeded::Chunk {
                observed: 5,
                maximum: 4
            })
        ));
        assert_eq!(large.remaining(), 5);
        let received = b.receive_owned(input).unwrap();
        let empty = b.receive_owned(Bytes::new()).unwrap();
        assert!(empty.charge.is_none());
        assert!(empty.into_bytes().is_empty());
        assert_eq!(b.connection_bytes(), 4);
        assert_eq!(received.into_bytes(), &b"abcd"[..]);
        assert_eq!(b.connection_bytes(), 0);
    }

    #[test]
    fn received_slices_do_not_retain_unbudgeted_parents() {
        let budget = BodyBudget::new(Arc::default(), 64, 64, 64);
        let mut held = Vec::new();
        let mut parents = Vec::new();
        for value in 0..64 {
            let parent = Bytes::from(vec![value; 65536]);
            held.push(budget.receive(parent.slice(100..101)).unwrap());
            parents.push(parent);
        }
        assert_eq!(budget.connection_bytes(), 64);
        assert!(parents.iter().all(Bytes::is_unique));
        for (i, chunk) in held.iter().enumerate() {
            assert_eq!(chunk.as_ref(), &[i as u8]);
        }
        drop(held);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn exactly_sized_owned_frames_keep_their_storage() {
        let budget = BodyBudget::new(Arc::default(), 8192, 8192, 8192);
        let data = Bytes::from(vec![2; 8192]);
        let start = data.as_ptr();
        let frame = budget.receive(data).unwrap();
        assert_eq!(frame.as_ref().as_ptr(), start);
    }

    #[test]
    fn zero_length_receive_chunks_do_not_retain_budget_metadata() {
        let budget = BodyBudget::new(Arc::default(), 4, 4, 4);
        let zero = budget.receive(Bytes::new()).unwrap();
        assert!(zero._charge.is_none());
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn segmented_input_reserves_before_copying_and_shares_the_charge() {
        let budget = BodyBudget::new(Arc::default(), 4, 4, 4);
        let mut input = Bytes::from_static(b"ab").chain(Bytes::from_static(b"cd"));
        let held = budget.reserve(1).unwrap();
        assert!(budget.receive(&mut input).is_err());
        assert_eq!(input.remaining(), 4);
        drop(held);
        let frame = budget.receive(input).unwrap();
        assert_eq!(frame.as_ref(), b"abcd");
        let other = frame.clone();
        assert_eq!(frame.into_bytes(), &b"abcd"[..]);
        assert_eq!(budget.connection_bytes(), 4);
        drop(other);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn owned_and_borrowed_frames_agree_and_slices_keep_the_original_allocation() {
        let bytes = Bytes::from((0..=255).cycle().take(65536 + 72).collect::<Vec<_>>());
        for (length, maximum) in [(0, 7), (23, 7), (65536, 65536), (bytes.len(), 65536)] {
            let input = bytes.slice(..length);
            let expected: Vec<_> = input.chunks(maximum).collect();
            let borrowed: Vec<_> = Body::Borrowed(&input).chunks(maximum).collect();
            let owned: Vec<_> = Body::Owned(input.clone()).chunks(maximum).collect();
            assert_eq!(borrowed, expected);
            assert_eq!(owned, expected);
            for (chunk, source) in owned.iter().zip(expected) {
                assert_eq!(chunk.as_ptr(), source.as_ptr());
            }
        }
    }

    #[test]
    fn abandoning_a_partially_sent_body_retains_the_owner_until_the_last_slice() {
        struct Owner {
            bytes: Bytes,
            _charge: BodyCharge,
        }
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }
        let budget = BodyBudget::new(Arc::default(), 8, 8, 8);
        let owner = Owner {
            bytes: Bytes::from_static(b"12345678"),
            _charge: budget.reserve(8).unwrap(),
        };
        let mut chunks = Body::Owned(Bytes::from_owner(owner)).chunks(3);
        let first = chunks.next().unwrap();
        drop(chunks);
        assert_eq!(budget.stream_bytes(), 8);
        assert_eq!(budget.connection_bytes(), 8);
        drop(first);
        assert_eq!(budget.stream_bytes(), 0);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn duplex_sizing_preserves_the_last_reply_and_exact_quota() {
        let counter = Arc::new(AtomicUsize::new(0));
        let a = BodyBudget::new(counter.clone(), 8, 16, 8);
        let b = BodyBudget::new(counter, 8, 16, 8);
        assert_eq!(b.outbound_chunk_bytes(), 8);
        let held = a.reserve(8).unwrap();
        let sending = b.reserve(b.outbound_chunk_bytes()).unwrap();
        let reply = b.receive(Bytes::from_static(b"echo")).unwrap();
        assert_eq!(b.connection_bytes(), 16);
        assert!(b.reserve(1).is_err());
        drop((reply, sending, held));
        assert_eq!(b.connection_bytes(), 0);
        assert_eq!(b.outbound_chunk_bytes(), 8);
    }

    #[test]
    fn one_blocked_stream_does_not_consume_another_streams_budget_on_refusal() {
        let connection = Arc::default();
        let a = BodyBudget::new(Arc::clone(&connection), 8, 10, 8);
        let b = BodyBudget::new(connection, 8, 10, 8);
        let held = a.reserve(8).unwrap();
        assert_eq!(
            b.reserve(3).unwrap_err(),
            LimitExceeded::Body {
                observed: 11,
                maximum: 10
            }
        );
        assert_eq!(b.stream_bytes(), 0);
        let smaller = b.reserve(2).unwrap();
        assert_eq!(a.connection_bytes(), 10);
        drop(held);
        assert_eq!(b.connection_bytes(), 2);
        drop(smaller);
        assert_eq!(a.connection_bytes(), 0);
    }

    #[test]
    fn chunk_and_stream_failures_leave_the_existing_charge_intact() {
        let budget = BodyBudget::new(Arc::default(), 7, 16, 4);
        let held = budget.reserve(4).unwrap();
        assert_eq!(
            budget.reserve(5).unwrap_err(),
            LimitExceeded::Chunk {
                observed: 5,
                maximum: 4
            }
        );
        assert_eq!(
            budget.reserve(4).unwrap_err(),
            LimitExceeded::Body {
                observed: 8,
                maximum: 7
            }
        );
        assert_eq!(budget.stream_bytes(), 4);
        assert_eq!(budget.connection_bytes(), 4);
        drop(held);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[test]
    fn an_overflowing_reservation_cannot_wrap_or_release_someone_elses_bytes() {
        let budget = BodyBudget::new(Arc::default(), usize::MAX, usize::MAX, usize::MAX);
        let held = budget.reserve(usize::MAX).unwrap();
        assert!(budget.reserve(1).is_err());
        assert_eq!(budget.stream_bytes(), usize::MAX);
        drop(held);
        assert_eq!(budget.connection_bytes(), 0);
    }

    #[derive(Debug)]
    struct TestLimit(Arc<AtomicUsize>);

    impl SharedByteLimit for TestLimit {
        fn reserve(&self, bytes: usize) -> Result<(), LimitExceeded> {
            assert!(bytes > 0);
            reserve_counter(&self.0, bytes, 4)
        }

        fn release(&self, bytes: usize) {
            assert!(bytes > 0);
            assert!(self.0.fetch_sub(bytes, Ordering::AcqRel) >= bytes);
        }
    }

    #[test]
    fn an_existing_limit_keeps_its_allocation_and_counter_across_budgets() {
        let used = Arc::new(AtomicUsize::new(0));
        let limit: Arc<dyn SharedByteLimit> = Arc::new(TestLimit(used.clone()));
        let first = SharedByteBudget::from_arc(limit.clone());
        let second = SharedByteBudget::from_arc(limit.clone());
        assert!(Arc::ptr_eq(&first.0, &limit));
        assert!(Arc::ptr_eq(&second.0, &limit));
        let stream =
            |limit| BodyBudget::new_with_shared_bytes(Arc::default(), 8, 8, 8, Some(limit));
        let first = stream(first);
        let second = stream(second);
        let held = first.reserve(4).unwrap();
        assert!(second.reserve(1).is_err());
        assert_eq!(second.stream_bytes(), 0);
        assert_eq!(second.connection_bytes(), 0);
        assert_eq!(used.load(Ordering::Acquire), 4);
        drop(held);
        drop(second.reserve(4).unwrap());
        assert_eq!(used.load(Ordering::Acquire), 0);
    }

    #[test]
    fn shared_refusal_rolls_back_local_charges_and_only_the_last_owner_releases() {
        let used = Arc::new(AtomicUsize::new(0));
        let limit = SharedByteBudget::new(TestLimit(used.clone()));
        let (send, recv) =
            BodyDirection::pair_with_shared_bytes(Arc::default(), 8, 8, 8, Some(limit));
        drop(send.budget().reserve(0).unwrap());
        let chunk = recv.budget().receive(Bytes::from_static(b"data")).unwrap();
        let retained = chunk.clone();
        assert!(matches!(
            send.budget().reserve(1),
            Err(LimitExceeded::Body {
                observed: 5,
                maximum: 4
            })
        ));
        assert_eq!(send.budget().stream_bytes(), 4);
        assert_eq!(recv.budget().connection_bytes(), 4);
        drop((send, recv, chunk));
        assert_eq!(used.load(Ordering::Acquire), 4);
        drop(retained);
        assert_eq!(used.load(Ordering::Acquire), 0);
    }
}
