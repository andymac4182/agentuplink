//! Bounded HTTP/3 DATA transfers for both halves of a peer exchange.
//!
//! The caller tracks connection state and supplies an absolute deadline.
//! Reserving each physical chunk keeps queued bytes within the shared budget.

use std::sync::Arc;

use bytes::Bytes;
use h3::error::{Code, StreamError};
use mesh_http::{Body, BodyBudget, Chunk, LimitExceeded, ReceivedChunk};
use tokio::time::{Instant, timeout_at};

/// Preserve the stream side so the caller can classify client GOAWAY and
/// request rejection separately from server failures.
#[derive(Debug)]
pub enum Error {
    /// The caller's deadline elapsed.
    Timeout,
    /// The body or chunk would exceed its budget.
    Limit(LimitExceeded),
    /// Request upload or response download failed.
    Client(StreamError),
    /// Request download or response upload failed.
    Server(StreamError),
}

trait ResetSend {
    fn reset_send(&mut self);
}

// A cancelled future can leave part of a DATA frame buffered even if the
// stream stays alive. Reset that direction before releasing its reservation.
// A FIN midway through a frame would close the entire HTTP/3 connection.
struct UnfinishedWrite<'a, T: ResetSend, R: FnOnce()> {
    stream: &'a mut T,
    on_reset: Option<R>,
}

impl<T: ResetSend, R: FnOnce()> UnfinishedWrite<'_, T, R> {
    fn charge(&mut self, budget: &Arc<BodyBudget>, chunk: Bytes) -> Result<Bytes, Error> {
        budget.reserve_bytes(chunk).map_err(|error| {
            // A full body window is recoverable. Oversized chunks reset the
            // stream, as do timeouts and futures abandoned during DATA.
            if matches!(error, LimitExceeded::Body { .. }) {
                self.on_reset = None;
            }
            Error::Limit(error)
        })
    }

    fn complete(mut self) {
        self.on_reset = None;
    }
}

impl<T: ResetSend, R: FnOnce()> Drop for UnfinishedWrite<'_, T, R> {
    fn drop(&mut self) {
        if let Some(on_reset) = self.on_reset.take() {
            self.stream.reset_send();
            on_reset();
        }
    }
}

// The two H3 RequestStream types expose identical DATA methods but no
// shared trait. Bind directly to each, including split send/receive halves.
macro_rules! body_io {
    ($side:ident, $variant:ident) => {
        #[doc = concat!("DATA operations on an HTTP/3 ", stringify!($side), " stream.")]
        pub mod $side {
            use super::*;
            use h3::$side::RequestStream;

            impl<S: h3::quic::SendStream<Bytes>> ResetSend for RequestStream<S, Bytes> {
                fn reset_send(&mut self) {
                    self.stop_stream(Code::H3_REQUEST_CANCELLED);
                }
            }

            /// Send one charged frame. Dropping the pending write or exceeding
            /// the deadline resets this direction, even if the stream is kept.
            pub async fn send_chunk_until<S: h3::quic::SendStream<Bytes>>(
                stream: &mut RequestStream<S, Bytes>,
                budget: &Arc<BodyBudget>,
                deadline: Instant,
                chunk: Bytes,
            ) -> Result<(), Error> {
                send_chunk_until_with_reset(stream, budget, deadline, chunk, || {}).await
            }

            /// As [`send_chunk_until`], notifying the owner if this operation
            /// resets the send half. The callback runs synchronously, including
            /// when a pending future is dropped. A caller that normally resets
            /// unfinished streams on drop can mark this direction as closed.
            pub async fn send_chunk_until_with_reset<S: h3::quic::SendStream<Bytes>>(
                stream: &mut RequestStream<S, Bytes>,
                budget: &Arc<BodyBudget>,
                deadline: Instant,
                chunk: Bytes,
                on_reset: impl FnOnce(),
            ) -> Result<(), Error> {
                let mut write = UnfinishedWrite {
                    stream,
                    on_reset: Some(on_reset),
                };
                let chunk = write.charge(budget, chunk)?;
                let result = timeout_at(deadline, write.stream.send_data(chunk))
                    .await
                    .map_err(|_| Error::Timeout)?;
                // An ordinary H3 error keeps the caller's reset policy.
                write.complete();
                result.map_err(Error::$variant)
            }

            /// Send a logical body one chunk at a time under a single deadline.
            /// Owned slices keep their original backing allocation.
            pub async fn send_body_until<S: h3::quic::SendStream<Bytes>>(
                stream: &mut RequestStream<S, Bytes>,
                budget: &Arc<BodyBudget>,
                deadline: Instant,
                body: Body<'_>,
            ) -> Result<(), Error> {
                for chunk in body.chunks(budget.outbound_chunk_bytes()) {
                    send_chunk_until(stream, budget, deadline, chunk).await?;
                }
                Ok(())
            }

            /// Receive a charged portion of DATA, or None at end of stream.
            /// Stop the peer on timeout or an oversized chunk. Aggregate
            /// budget exhaustion is reported without resetting the stream.
            pub async fn recv_chunk_until<S: h3::quic::RecvStream>(
                stream: &mut RequestStream<S, Bytes>,
                budget: &Arc<BodyBudget>,
                deadline: Instant,
            ) -> Result<Option<Chunk>, Error> {
                recv_owned_chunk_until(stream, budget, deadline)
                    .await
                    .map(|chunk| chunk.map(ReceivedChunk::into_shared))
            }

            /// Receive one DATA buffer under the same limits and deadline as
            /// [`recv_chunk_until`], retaining its charge inline until handoff.
            pub async fn recv_owned_chunk_until<S: h3::quic::RecvStream>(
                stream: &mut RequestStream<S, Bytes>,
                budget: &Arc<BodyBudget>,
                deadline: Instant,
            ) -> Result<Option<ReceivedChunk>, Error> {
                let data = timeout_at(deadline, stream.recv_data())
                    .await
                    .map_err(|_| {
                        stream.stop_sending(Code::H3_REQUEST_CANCELLED);
                        Error::Timeout
                    })?
                    .map_err(Error::$variant)?;
                let Some(data) = data else {
                    return Ok(None);
                };
                budget
                    .receive_owned(data)
                    .inspect_err(|error| {
                        if matches!(error, LimitExceeded::Chunk { .. }) {
                            stream.stop_sending(Code::H3_REQUEST_CANCELLED);
                        }
                    })
                    .map(Some)
                    .map_err(Error::Limit)
            }
        }
    };
}

body_io!(client, Client);
body_io!(server, Server);

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[derive(Default)]
    struct Stream(usize);

    impl ResetSend for Stream {
        fn reset_send(&mut self) {
            self.0 += 1;
        }
    }

    #[test]
    fn only_a_reset_transfers_cleanup_from_the_stream_owner() {
        let budget = BodyBudget::new(Arc::new(AtomicUsize::new(0)), 1, 1, 1);
        let mut stream = Stream::default();
        let mut resets = 0;
        let mut first = guard(&mut stream, &mut resets);
        let held = first.charge(&budget, Bytes::from_static(b"a")).unwrap();
        first.complete();
        let mut full = guard(&mut stream, &mut resets);
        assert!(matches!(
            full.charge(&budget, Bytes::from_static(b"b")),
            Err(Error::Limit(LimitExceeded::Body { .. }))
        ));
        drop(full);
        drop(held);
        assert_eq!((stream.0, resets), (0, 0));

        let mut large = guard(&mut stream, &mut resets);
        assert!(matches!(
            large.charge(&budget, Bytes::from_static(b"ab")),
            Err(Error::Limit(LimitExceeded::Chunk { .. }))
        ));
        drop(large);
        assert_eq!((stream.0, resets), (1, 1));

        let mut pending = guard(&mut stream, &mut resets);
        let bytes = pending.charge(&budget, Bytes::from_static(b"c")).unwrap();
        drop(pending);
        assert_eq!((stream.0, resets), (2, 2));
        assert_eq!(budget.stream_bytes(), 1);
        drop(bytes);
        assert_eq!(budget.stream_bytes(), 0);
    }

    fn guard<'a>(
        stream: &'a mut Stream,
        resets: &'a mut usize,
    ) -> UnfinishedWrite<'a, Stream, impl FnOnce() + 'a> {
        UnfinishedWrite {
            stream,
            on_reset: Some(move || *resets += 1),
        }
    }
}
