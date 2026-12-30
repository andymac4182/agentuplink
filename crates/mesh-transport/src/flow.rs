//! Peer stream admission, and aggregate QUIC credit with the `quic` feature.

use mesh_http::BodyBudget;
use std::sync::{Arc, atomic::AtomicUsize};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::admission::{AdmissionReservation, StreamDirection};

/// The default maximum body bytes counted for one request direction.
pub const DEFAULT_PEER_STREAM_BODY_BYTES: usize = 256 * 1024;

/// The default maximum body bytes counted across one HTTP/3 connection.
pub const DEFAULT_PEER_CONNECTION_BODY_BYTES: usize = 8 * 1024 * 1024;

/// The default number of simultaneously admitted request streams per peer
/// connection.
pub const DEFAULT_PEER_STREAMS_PER_CONNECTION: usize = 128;

#[cfg(feature = "quic")]
/// The initial and live connection credit must agree. MAX_DATA already
/// advertised in a handshake cannot be retracted. Keep room for the three
/// unidirectional HTTP/3 streams even with a tiny application quota (RFC
/// 9114 section 6.2). Application body limits remain independent.
pub fn connection_window(body_bytes: usize) -> Result<quinn::VarInt, quinn::VarIntBoundsExceeded> {
    quinn::VarInt::from_u64((body_bytes as u64).saturating_add(3 * 1024))
}

#[cfg(feature = "quic")]
/// Bound the credit one idle stream can consume. Quinn applies this to both
/// stream types. HTTP/3 needs at least 1 KiB for each control or QPACK stream,
/// including when the application has a smaller body limit.
pub fn stream_window(body_bytes: usize) -> Result<quinn::VarInt, quinn::VarIntBoundsExceeded> {
    quinn::VarInt::from_u64(body_bytes.max(1024) as u64)
}

#[cfg(feature = "quic")]
/// Advertise room for framing on a default 256 KiB burst. Larger header
/// sections still flow under ordinary QUIC credit updates. Leave custom
/// per-stream limits, low connection budgets and denser profiles unchanged.
pub fn peer_stream_window(
    stream_bytes: usize,
    connection_bytes: usize,
    streams: usize,
) -> Result<quinn::VarInt, quinn::VarIntBoundsExceeded> {
    PeerWindows {
        stream_bytes,
        connection_bytes,
        streams,
    }
    .stream_credit()
    .map(|(window, _)| window)
}

#[cfg(feature = "quic")]
/// QUIC credit derived from the peer's validated application limits.
/// Use the same profile before and after the handshake, since reducing
/// a live window cannot retract credit the peer has already seen.
#[derive(Clone, Copy, Debug)]
pub struct PeerWindows {
    /// Application bytes per direction on a stream.
    pub stream_bytes: usize,
    /// Application bytes across the connection.
    pub connection_bytes: usize,
    /// Maximum simultaneous bidirectional streams.
    pub streams: usize,
}

#[cfg(feature = "quic")]
impl PeerWindows {
    // HTTP/3 control and QPACK streams, with room for extensions.
    const UNI_STREAMS: quinn::VarInt = quinn::VarInt::from_u32(16);

    #[inline]
    fn stream_credit(self) -> Result<(quinn::VarInt, bool), quinn::VarIntBoundsExceeded> {
        // Share only the profile that has room for first-flight framing.
        // Custom limits must keep their full initial allowance.
        let shared = self.streams <= DEFAULT_PEER_STREAMS_PER_CONNECTION
            && self.stream_bytes == DEFAULT_PEER_STREAM_BODY_BYTES
            && self.connection_bytes >= DEFAULT_PEER_CONNECTION_BODY_BYTES;
        let extra = if shared { 2 * 1024 } else { 0 };
        Ok((stream_window(self.stream_bytes + extra)?, shared))
    }

    #[inline]
    fn connection_credit(
        self,
    ) -> Result<(quinn::VarInt, quinn::VarInt), quinn::VarIntBoundsExceeded> {
        Ok((
            connection_window(self.connection_bytes)?,
            quinn::VarInt::from_u64(self.streams as u64)?,
        ))
    }

    /// Set initial windows and stream counts without changing liveness policy.
    /// Returns whether the caller should enable its Quinn shared-window
    /// extension. Enable it last, since setting explicit windows clears it.
    #[inline]
    pub fn apply_initial(
        self,
        transport: &mut quinn::TransportConfig,
    ) -> Result<bool, quinn::VarIntBoundsExceeded> {
        let (window, streams) = self.connection_credit()?;
        let (stream, shared) = self.stream_credit()?;
        transport
            .max_concurrent_bidi_streams(streams)
            .max_concurrent_uni_streams(Self::UNI_STREAMS)
            .stream_receive_window(stream)
            .receive_window(window)
            .send_window(window.into_inner());
        Ok(shared)
    }

    /// Apply the same connection credit and stream counts to a live connection.
    #[inline]
    pub fn apply_live(
        self,
        connection: &quinn::Connection,
    ) -> Result<(), quinn::VarIntBoundsExceeded> {
        let (window, streams) = self.connection_credit()?;
        connection.set_receive_window(window);
        connection.set_send_window(window.into_inner());
        connection.set_max_concurrent_bi_streams(streams);
        connection.set_max_concurrent_uni_streams(Self::UNI_STREAMS);
        Ok(())
    }
}

/// Acquire one stream place, preserving the original FIFO wait on contention.
///
/// The caller checks for an already closed connection first. An immediate
/// grant needs no timer or close listener. Only a queued checkout calls
/// `on_wait`. Its future must report local cancellation and terminal
/// transport closure. Either takes priority over a simultaneous grant.
/// The caller must also recheck terminal state after a queued grant, as
/// the transport can stop between the two polls. A grant at or beyond
/// the deadline is returned to the semaphore, even on the immediate path.
/// `capacity` supplies the caller's error for an exhausted deadline or
/// a closed semaphore. The semaphore belongs to the drain as well as to
/// checkouts, so a dead connection must not close it to wake this wait.
pub async fn acquire_stream_before<E, Stop>(
    permits: &Arc<Semaphore>,
    deadline: tokio::time::Instant,
    on_wait: impl FnOnce() -> Stop,
    capacity: impl Fn() -> E,
) -> Result<OwnedSemaphorePermit, E>
where
    Stop: Future<Output = E>,
{
    use std::{future::poll_fn, pin::pin, task::Poll};

    // timeout_at polls the inner future first. If both are ready when a
    // waiter resumes, never let the expired place escape to dispatch.
    let admit = |place| {
        if tokio::time::Instant::now() >= deadline {
            Err(capacity())
        } else {
            Ok(place)
        }
    };
    let mut permit = pin!(permits.clone().acquire_owned());
    let first = poll_fn(|cx| Poll::Ready(permit.as_mut().poll(cx))).await;
    if let Poll::Ready(result) = first {
        return admit(result.map_err(|_| capacity())?);
    }

    let mut stop = pin!(on_wait());
    let mut checkout = pin!(tokio::time::timeout_at(deadline, permit));
    poll_fn(|cx| {
        if let Poll::Ready(error) = stop.as_mut().poll(cx) {
            return Poll::Ready(Err(error));
        }
        match checkout.as_mut().poll(cx) {
            Poll::Ready(Ok(Ok(place))) => Poll::Ready(admit(place)),
            Poll::Ready(_) => Poll::Ready(Err(capacity())),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}

/// A single stream admission shared by the send and receive directions.
/// Each half keeps its byte budget. Retaining a received body chunk keeps
/// only byte credit, so a stalled consumer cannot hold a stream place.
pub struct StreamLease {
    direction: Option<StreamDirection>,
    permits: Arc<Semaphore>,
}

impl StreamLease {
    /// Take ownership of an admitted stream and create both halves.
    ///
    /// # Panics
    /// Panics if the supplied permit does not represent exactly one stream.
    pub fn pair(
        permit: OwnedSemaphorePermit,
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
    ) -> (Self, Self) {
        Self::pair_with_budget(
            permit,
            connection,
            max_stream,
            max_connection,
            max_chunk,
            None,
        )
    }

    /// Take ownership of a local stream permit and a peer-wide stream
    /// reservation, and create both body directions with shared peer/global
    /// byte limits.
    ///
    /// The peer-wide stream reservation is released when both stream
    /// directions are dropped. Retained body chunks keep only their byte
    /// charges and do not keep the active-stream permit.
    ///
    /// # Panics
    /// Both permits must represent exactly one active stream.
    pub fn pair_with_admission(
        permit: OwnedSemaphorePermit,
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
        admission: AdmissionReservation,
    ) -> (Self, Self) {
        Self::pair_with_budget(
            permit,
            connection,
            max_stream,
            max_connection,
            max_chunk,
            Some(admission),
        )
    }

    fn pair_with_budget(
        permit: OwnedSemaphorePermit,
        connection: Arc<AtomicUsize>,
        max_stream: usize,
        max_connection: usize,
        max_chunk: usize,
        admission: Option<AdmissionReservation>,
    ) -> (Self, Self) {
        assert_eq!(permit.num_permits(), 1);
        let permits = permit.semaphore().clone();
        let other = permits.clone();
        let (send, recv) =
            StreamDirection::pair(connection, max_stream, max_connection, max_chunk, admission);
        // Prepare both owners first. Only infallible moves follow the transfer.
        permit.forget();
        (
            Self {
                direction: Some(send),
                permits,
            },
            Self {
                direction: Some(recv),
                permits: other,
            },
        )
    }

    /// Finish this stream direction and return its slot once both directions
    /// have ended. Retained body charges remain independent of the slot.
    pub(crate) fn finish(&mut self) {
        if self.direction.take().is_some_and(StreamDirection::finish) {
            self.permits.add_permits(1);
        }
    }
}

impl std::ops::Deref for StreamLease {
    type Target = Arc<BodyBudget>;

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.direction
            .as_ref()
            .expect("live stream direction")
            .budget()
    }
}

impl Drop for StreamLease {
    fn drop(&mut self) {
        self.finish();
    }
}

#[cfg(test)]
mod lease_tests {
    use super::*;
    use crate::admission::{
        AdmissionBudget, AdmissionBudgetDirectory, AdmissionLimits, AdmissionResource,
    };
    use std::sync::atomic::Ordering;

    fn pair(places: &Arc<Semaphore>, bytes: &Arc<AtomicUsize>) -> (StreamLease, StreamLease) {
        StreamLease::pair(
            places.clone().try_acquire_owned().unwrap(),
            bytes.clone(),
            16,
            16,
            8,
        )
    }

    #[test]
    fn immediate_checkout_needs_no_timer_or_close_listener() {
        use std::{
            pin::pin,
            task::{Context, Waker},
        };
        let places = Arc::new(Semaphore::new(1));
        let mut cx = Context::from_waker(Waker::noop());
        let mut ready = pin!(acquire_stream_before(
            &places,
            tokio::time::Instant::now() + std::time::Duration::from_secs(60),
            || -> std::future::Pending<()> { panic!("queued an immediate grant") },
            || (),
        ));
        let std::task::Poll::Ready(Ok(permit)) = ready.as_mut().poll(&mut cx) else {
            panic!("a free stream must be granted on the first poll")
        };
        assert_eq!(places.available_permits(), 0);
        drop(permit);
        assert_eq!(places.available_permits(), 1);
    }

    #[test]
    fn checkout_race_expired_free_permit_never_reaches_the_caller() {
        use std::{
            pin::pin,
            task::{Context, Poll, Waker},
        };
        let places = Arc::new(Semaphore::new(1));
        let mut cx = Context::from_waker(Waker::noop());
        // A free place does not need a Tokio timer, including on expiry.
        let mut expired = pin!(acquire_stream_before(
            &places,
            tokio::time::Instant::now(),
            || -> std::future::Pending<()> { panic!("no listener needed") },
            || (),
        ));
        assert!(matches!(
            expired.as_mut().poll(&mut cx),
            Poll::Ready(Err(()))
        ));
        assert_eq!(places.available_permits(), 1);
    }

    #[test]
    fn ending_a_queued_checkout_passes_a_racing_grant_to_the_next_waiter() {
        use std::{
            pin::pin,
            task::{Context, Poll, Waker},
            time::Duration,
        };
        use tokio::{sync::oneshot, time::Instant};
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let places = Arc::new(Semaphore::new(1));
            let held = places.clone().try_acquire_owned().unwrap();
            let deadline = Instant::now() + Duration::from_secs(60);
            let (signal, ended) = oneshot::channel::<()>();
            let mut cx = Context::from_waker(Waker::noop());
            let mut first = pin!(acquire_stream_before(
                &places,
                deadline,
                || async {
                    ended.await.unwrap();
                    "closed"
                },
                || "full",
            ));
            assert!(first.as_mut().poll(&mut cx).is_pending());
            let mut next = pin!(acquire_stream_before(
                &places,
                deadline,
                std::future::pending,
                || "full",
            ));
            assert!(next.as_mut().poll(&mut cx).is_pending());
            drop(held);
            assert!(next.as_mut().poll(&mut cx).is_pending());
            signal.send(()).unwrap();
            assert!(matches!(
                first.as_mut().poll(&mut cx),
                Poll::Ready(Err("closed"))
            ));
            let permit = next.await.unwrap();
            assert_eq!(places.available_permits(), 0);
            let expired =
                acquire_stream_before(&places, Instant::now(), std::future::pending, || "full")
                    .await;
            assert!(matches!(expired, Err("full")));
            drop(permit);
            assert_eq!(places.available_permits(), 1);
        });
    }

    #[test]
    fn retained_chunks_hold_bytes_but_release_stream_in_either_order() {
        for reverse in [false, true] {
            let places = Arc::new(Semaphore::new(1));
            let weak = Arc::downgrade(&places);
            let bytes = Arc::new(AtomicUsize::new(0));
            let (send, recv) = pair(&places, &bytes);
            let owned = recv
                .receive_owned(bytes::Bytes::from_static(b"abcd"))
                .unwrap();
            let shared = recv.receive(bytes::Bytes::from_static(b"efgh")).unwrap();
            let held = shared.clone();
            assert_eq!(send.stream_bytes(), 8);
            let (first, second) = if reverse { (recv, send) } else { (send, recv) };
            drop(first);
            assert_eq!(places.available_permits(), 0);
            assert_eq!(second.stream_bytes(), 8);
            drop(second);
            assert_eq!(places.available_permits(), 1);
            let next = pair(&places, &bytes);
            let in_flight = next.0.reserve(8).unwrap();
            assert!(next.1.reserve(1).is_err());
            assert_eq!(next.0.stream_bytes(), 8);
            drop(in_flight);
            drop(next);
            drop(places);
            assert!(weak.upgrade().is_none());
            assert_eq!(bytes.load(Ordering::Acquire), 8);
            drop(shared);
            assert_eq!(bytes.load(Ordering::Acquire), 8);
            drop(owned);
            assert_eq!(bytes.load(Ordering::Acquire), 4);
            drop(held);
            assert_eq!(bytes.load(Ordering::Acquire), 0);
        }
    }

    #[test]
    #[ignore = "release-mode stream pairing with 20,000 live peer scopes"]
    fn measure_admitted_stream_pairs() {
        const COUNT: usize = 20_000;
        const ROUNDS: usize = 10;
        let limits = AdmissionLimits::new(1, 1, 1, 1024);
        let directory = AdmissionBudgetDirectory::new(limits, limits, COUNT).unwrap();
        let peers: Vec<_> = (0..COUNT)
            .map(|n| {
                (
                    directory.budget_for(n).unwrap(),
                    Arc::new(Semaphore::new(1)),
                    Arc::new(AtomicUsize::new(0)),
                )
            })
            .collect();
        for with_body in [false, true] {
            let start = std::time::Instant::now();
            for _ in 0..ROUNDS {
                for (budget, places, bytes) in &peers {
                    let reservation = budget
                        .try_reserve(AdmissionResource::ActiveStreams, 1)
                        .unwrap();
                    let (send, recv) = StreamLease::pair_with_admission(
                        places.clone().try_acquire_owned().unwrap(),
                        bytes.clone(),
                        1024,
                        1024,
                        1024,
                        reservation,
                    );
                    if with_body {
                        let body = recv
                            .receive(bytes::Bytes::from_static(&[0x5a; 1024]))
                            .unwrap();
                        drop(std::hint::black_box(body));
                    }
                    drop(std::hint::black_box((send, recv)));
                }
            }
            let elapsed = start.elapsed();
            assert_eq!(directory.global_usage().active_streams.used, 0);
            assert_eq!(directory.global_usage().charged_bytes.used, 0);
            assert!(
                peers
                    .iter()
                    .all(|(_, places, bytes)| places.available_permits() == 1
                        && bytes.load(Ordering::Acquire) == 0)
            );
            eprintln!(
                "peers={COUNT} admitted_pairs={} payload_bytes={} pair_us={} lease_bytes={}",
                COUNT * ROUNDS,
                usize::from(with_body) * 1024,
                elapsed.as_micros(),
                std::mem::size_of::<StreamLease>(),
            );
        }
    }

    fn admitted(places: &Arc<Semaphore>, budget: &AdmissionBudget) -> (StreamLease, StreamLease) {
        let stream = budget
            .try_reserve(AdmissionResource::ActiveStreams, 1)
            .unwrap();
        StreamLease::pair_with_admission(
            places.clone().try_acquire_owned().unwrap(),
            Arc::default(),
            8,
            8,
            8,
            stream,
        )
    }

    #[test]
    fn peer_stream_capacity_returns_before_retained_peer_bytes() {
        for send_first in [true, false] {
            let limits = AdmissionLimits::new(1, 1, 2, 8);
            let directory = AdmissionBudgetDirectory::new(limits, limits, 1).unwrap();
            let budget = directory.budget_for("peer-a").unwrap();
            let places = Arc::new(Semaphore::new(1));
            let (send, recv) = admitted(&places, &budget);
            let chunk = recv.receive(bytes::Bytes::from_static(b"held")).unwrap();
            let retained = chunk.clone();
            drop(chunk);
            let (mut first, mut last) = if send_first {
                (send, recv)
            } else {
                (recv, send)
            };
            first.finish();
            assert_eq!(budget.usage().peer.active_streams.used, 1);
            assert_eq!(budget.usage().global.active_streams.used, 1);
            assert_eq!(places.available_permits(), 0);
            last.finish();
            assert_eq!(places.available_permits(), 1);
            assert_eq!(budget.usage().peer.active_streams.used, 0);
            assert_eq!(budget.usage().global.active_streams.used, 0);
            assert_eq!(budget.usage().peer.charged_bytes.used, 4);
            assert_eq!(budget.usage().global.charged_bytes.used, 4);
            let replacement = admitted(&places, &budget);
            first.finish();
            last.finish();
            drop((first, last));
            assert_eq!(places.available_permits(), 0);
            assert_eq!(budget.usage().peer.active_streams.used, 1);
            assert_eq!(budget.usage().global.active_streams.used, 1);
            assert!(
                replacement
                    .1
                    .receive(bytes::Bytes::from_static(b"12345"))
                    .is_err()
            );
            drop(replacement);
            assert_eq!(places.available_permits(), 1);
            if send_first {
                drop(retained);
                assert_eq!(budget.usage().peer.charged_bytes.used, 0);
                drop(budget);
            } else {
                drop(budget);
                assert_eq!(directory.live_peer_count(), 1);
                drop(retained);
            }
            assert_eq!(directory.global_usage().charged_bytes.used, 0);
            assert_eq!(directory.live_peer_count(), 0);
        }
    }

    #[test]
    fn simultaneous_admitted_drops_release_both_scopes_once() {
        let limits = AdmissionLimits::new(1, 1, 1, 8);
        let directory = AdmissionBudgetDirectory::new(limits, limits, 1).unwrap();
        let budget = directory.budget_for("peer").unwrap();
        let places = Arc::new(Semaphore::new(1));
        let (send, recv) = admitted(&places, &budget);
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            s.spawn(|| {
                barrier.wait();
                drop(send);
            });
            barrier.wait();
            drop(recv);
        });
        assert_eq!(places.available_permits(), 1);
        assert_eq!(budget.usage().peer.active_streams.used, 0);
        assert_eq!(budget.usage().global.active_streams.used, 0);
    }

    #[test]
    #[cfg(panic = "unwind")]
    fn invalid_admission_and_handler_unwind_restore_local_and_shared_capacity() {
        use std::panic::{AssertUnwindSafe, catch_unwind};
        let limits = AdmissionLimits::new(1, 2, 1, 8);
        let directory = AdmissionBudgetDirectory::new(limits, limits, 1).unwrap();
        let budget = directory.budget_for("peer").unwrap();
        let places = Arc::new(Semaphore::new(2));
        for (resource, amount, local) in [
            (AdmissionResource::ActiveStreams, 1, 2),
            (AdmissionResource::ActiveStreams, 2, 1),
            (AdmissionResource::ChargedBytes, 1, 1),
        ] {
            let permit = places.clone().try_acquire_many_owned(local).unwrap();
            let charge = budget.try_reserve(resource, amount).unwrap();
            let invalid = catch_unwind(AssertUnwindSafe(|| {
                StreamLease::pair_with_admission(permit, Arc::default(), 8, 8, 8, charge)
            }));
            assert!(invalid.is_err());
            assert_eq!(places.available_permits(), 2);
            for usage in [budget.usage().peer, budget.usage().global] {
                assert_eq!(usage.active_streams.used, 0);
                assert_eq!(usage.charged_bytes.used, 0);
            }
        }
        let (send, recv) = admitted(&places, &budget);
        let cancelled = catch_unwind(AssertUnwindSafe(move || {
            let _live = recv;
            drop(send);
            panic!("handler cancelled");
        }));
        assert!(cancelled.is_err());
        assert_eq!(places.available_permits(), 2);
        assert_eq!(budget.usage().peer.active_streams.used, 0);
        assert_eq!(budget.usage().global.active_streams.used, 0);
    }

    #[test]
    fn cancelling_one_half_after_close_does_not_release_the_live_half() {
        let places = Arc::new(Semaphore::new(1));
        let (send, recv) = pair(&places, &Arc::new(AtomicUsize::new(0)));
        let task = async move {
            std::future::pending::<()>().await;
            drop(send);
        };
        places.close();
        drop(task);
        assert_eq!(places.available_permits(), 0);
        drop(recv);
        assert_eq!(places.available_permits(), 1);
        assert!(places.is_closed());
    }

    #[test]
    fn cancellation_before_or_after_grant_wakes_the_next_place() {
        use std::task::{Context, Poll, Wake, Waker};

        #[derive(Default)]
        struct Count(AtomicUsize);
        impl Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        for cancel_after_grant in [false, true] {
            let places = Arc::new(Semaphore::new(1));
            let bytes = Arc::new(AtomicUsize::new(0));
            let (a, b) = pair(&places, &bytes);
            let held = a.reserve(8).unwrap();
            let mut live_half = Some(b);
            let first_wake = Arc::new(Count::default());
            let next_wake = Arc::new(Count::default());
            let first_waker = Waker::from(first_wake.clone());
            let next_waker = Waker::from(next_wake.clone());
            let mut next_cx = Context::from_waker(&next_waker);
            let mut next = std::pin::pin!(places.clone().acquire_owned());
            {
                let mut first = std::pin::pin!(places.clone().acquire_owned());
                let mut first_cx = Context::from_waker(&first_waker);
                assert!(first.as_mut().poll(&mut first_cx).is_pending());
                assert!(next.as_mut().poll(&mut next_cx).is_pending());
                drop(a);
                assert_eq!(first_wake.0.load(Ordering::Relaxed), 0);
                if cancel_after_grant {
                    drop(live_half.take());
                    assert_eq!(first_wake.0.load(Ordering::Relaxed), 1);
                }
                assert_eq!(next_wake.0.load(Ordering::Relaxed), 0);
                // Drop the future itself, including an unobserved grant.
            }
            if !cancel_after_grant {
                assert_eq!(next_wake.0.load(Ordering::Relaxed), 0);
                drop(live_half.take());
                assert_eq!(first_wake.0.load(Ordering::Relaxed), 0);
            }
            assert_eq!(next_wake.0.load(Ordering::Relaxed), 1);
            let Poll::Ready(Ok(place)) = next.poll(&mut next_cx) else {
                panic!("next waiter did not receive the released place");
            };
            assert_eq!(places.available_permits(), 0);
            assert_eq!(bytes.load(Ordering::Acquire), 8);
            drop(place);
            assert_eq!(places.available_permits(), 1);
            drop(held);
            assert_eq!(bytes.load(Ordering::Acquire), 0);
        }
    }

    #[test]
    fn simultaneous_halves_release_one_place() {
        let places = Arc::new(Semaphore::new(1));
        let (send, recv) = pair(&places, &Arc::new(AtomicUsize::new(0)));
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            s.spawn(|| {
                barrier.wait();
                drop(send);
            });
            barrier.wait();
            drop(recv);
        });
        assert_eq!(places.available_permits(), 1);
    }

    #[test]
    #[cfg(panic = "unwind")]
    fn unwind_before_and_after_transfer_releases_exact_count() {
        let places = Arc::new(Semaphore::new(2));
        for n in [2, 1] {
            let permit = places.clone().try_acquire_many_owned(n).unwrap();
            let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let (send, _recv) =
                    StreamLease::pair(permit, Arc::new(AtomicUsize::new(0)), 8, 8, 4);
                drop(send);
                panic!("handler cancelled");
            }));
            assert!(panic.is_err());
            assert_eq!(places.available_permits(), 2);
        }
    }
}

#[cfg(all(test, feature = "quic"))]
mod tests {
    use super::*;

    #[test]
    fn sharing_and_framing_use_the_same_boundaries() {
        const S: usize = 256 * 1024;
        const C: usize = 8 * 1024 * 1024;
        for (stream_bytes, connection_bytes, streams, shared) in [
            (S, C, 128, true),
            (S, C + 1, 127, true),
            (S, C, 129, false),
            (S, C - 1, 128, false),
            (S - 1, C, 128, false),
            (S + 1, C, 128, false),
            (1, 1, 1, false),
        ] {
            let limits = PeerWindows {
                stream_bytes,
                connection_bytes,
                streams,
            };
            let mut transport = quinn::TransportConfig::default();
            assert_eq!(limits.apply_initial(&mut transport).unwrap(), shared);
            let expected = if shared {
                S + 2048
            } else {
                stream_bytes.max(1024)
            };
            assert_eq!(
                limits.stream_credit().unwrap().0.into_inner(),
                expected as u64
            );
            let (window, count) = limits.connection_credit().unwrap();
            assert_eq!(window.into_inner(), connection_bytes as u64 + 3072);
            assert_eq!(count.into_inner(), streams as u64);
        }
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn oversized_credit_is_rejected_before_configuring_quinn() {
        let mut transport = quinn::TransportConfig::default();
        let ok = PeerWindows {
            stream_bytes: 1,
            connection_bytes: 1,
            streams: 1,
        };
        for limits in [
            PeerWindows {
                connection_bytes: usize::MAX,
                ..ok
            },
            PeerWindows {
                stream_bytes: usize::MAX,
                ..ok
            },
            PeerWindows {
                streams: usize::MAX,
                ..ok
            },
        ] {
            assert!(limits.apply_initial(&mut transport).is_err());
        }
    }

    #[test]
    fn first_flight_framing_preserves_explicit_limits() {
        const MIB: usize = 1024 * 1024;
        assert_eq!(
            peer_stream_window(MIB / 4, 8 * MIB, 128)
                .unwrap()
                .into_inner(),
            258 * 1024
        );
        for (bytes, connection, streams) in [
            (1, 1, 128),
            (65536, 65536, 128),
            (MIB / 4, MIB / 4, 128),
            (MIB, 8 * MIB, 128),
            (MIB / 4, 8 * MIB, 256),
        ] {
            assert_eq!(
                peer_stream_window(bytes, connection, streams).unwrap(),
                stream_window(bytes).unwrap()
            );
        }
    }

    #[test]
    fn credit_adds_control_headroom_and_does_not_truncate_large_values() {
        assert_eq!(connection_window(1).unwrap().into_inner(), 3073);
        assert_eq!(connection_window(65536).unwrap().into_inner(), 65536 + 3072);
        assert_eq!(stream_window(1).unwrap().into_inner(), 1024);
        assert_eq!(stream_window(4096).unwrap().into_inner(), 4096);
        #[cfg(target_pointer_width = "64")]
        assert!(connection_window(usize::MAX).is_err());
    }
}
