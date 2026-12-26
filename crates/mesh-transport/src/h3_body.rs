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
struct UnfinishedWrite<'a, T: ResetSend>(Option<&'a mut T>);

impl<T: ResetSend> Drop for UnfinishedWrite<'_, T> {
    fn drop(&mut self) {
        if let Some(stream) = self.0.take() {
            stream.reset_send();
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
                let _charge = budget
                    .reserve(chunk.len())
                    .inspect_err(|error| {
                        if matches!(error, LimitExceeded::Chunk { .. }) {
                            stream.reset_send();
                        }
                    })
                    .map_err(Error::Limit)?;
                let mut write = UnfinishedWrite(Some(stream));
                let stream = write.0.as_mut().expect("write just armed");
                let result = timeout_at(deadline, stream.send_data(chunk))
                    .await
                    .map_err(|_| Error::Timeout)?;
                // Disarm on both success and an ordinary H3 error.
                write.0 = None;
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
