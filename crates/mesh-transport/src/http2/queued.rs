//! A body writer can hand bytes to h2 faster than its driver drains them.
//! Bound the accepted bytes per sender to one chunk's worth. Smaller writes
//! can still batch. Only this stream waits for its own queued DATA, and a
//! stalled stream cannot take the entire connection's application budget.

use std::sync::Arc;

use bytes::Bytes;
use mesh_http::{BodyBudget, BodyCharge, LimitExceeded};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};

use super::Error;

#[derive(Default)]
pub(super) struct SendQueue(Option<Arc<Semaphore>>);

impl SendQueue {
    pub(super) async fn charge(
        &mut self,
        bytes: Bytes,
        deadline: Instant,
        budget: &Arc<BodyBudget>,
        maximum: usize,
    ) -> Result<Bytes, Error> {
        if bytes.is_empty() {
            return Ok(bytes);
        }
        if Instant::now() >= deadline {
            return Err(Error::Timeout);
        }
        // The HTTP/2 limits fit u32. On narrower platforms an unusually
        // large frame uses the whole queue, never a truncated byte count.
        let capacity = maximum.min(Semaphore::MAX_PERMITS);
        let queue = self
            .0
            .get_or_insert_with(|| Arc::new(Semaphore::new(capacity)));
        // Match the body splitter when the connection has room for
        // only one more full chunk. Otherwise two half-chunks can fill
        // the queue together and leave no room for the reply. This weight
        // only schedules our own queue. Charge the exact DATA length below.
        let weight = if budget.outbound_chunk_bytes() < budget.max_chunk_bytes() {
            bytes.len().saturating_mul(2)
        } else {
            bytes.len()
        };
        let units = u32::try_from(weight.min(capacity)).map_err(|_| Error::InvalidLimits)?;
        let permit = timeout_at(deadline, queue.clone().acquire_many_owned(units))
            .await
            .map_err(|_| Error::Timeout)?
            .map_err(|_| Error::StreamEnded)?;
        let charge = budget.reserve(bytes.len()).map_err(|err| match err {
            LimitExceeded::Chunk { observed, maximum } => {
                Error::ChunkTooLarge { observed, maximum }
            }
            LimitExceeded::Body { observed, maximum } => Error::BodyTooLarge { observed, maximum },
        })?;
        Ok(Bytes::from_owner(QueuedData {
            bytes,
            _charge: charge,
            _permit: permit,
        }))
    }
}

struct QueuedData {
    bytes: Bytes,
    // Field order matters. Release all body counters before waking a writer.
    _charge: BodyCharge,
    _permit: OwnedSemaphorePermit,
}

impl AsRef<[u8]> for QueuedData {
    fn as_ref(&self) -> &[u8] {
        &self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{sync::atomic::AtomicUsize, time::Duration};

    fn budget() -> Arc<BodyBudget> {
        BodyBudget::new(Arc::new(AtomicUsize::new(0)), 4, 4, 4)
    }

    fn deadline() -> Instant {
        Instant::now() + Duration::from_secs(1)
    }

    #[tokio::test(start_paused = true)]
    async fn last_split_returns_credit_before_the_next_writer_runs() {
        let budget = budget();
        let mut queue = SendQueue::default();
        let mut data = queue
            .charge(Bytes::from_static(b"abcd"), deadline(), &budget, 4)
            .await
            .unwrap();
        let retained = data.split_to(1);
        drop(data);
        let next = queue.charge(Bytes::from_static(b"efgh"), deadline(), &budget, 4);
        tokio::pin!(next);
        tokio::select! {
            biased;
            result = &mut next => panic!("retained split released credit: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert_eq!((budget.stream_bytes(), budget.connection_bytes()), (4, 4));
        drop(retained);
        let accepted = next.await.unwrap();
        assert_eq!(accepted.as_ref(), b"efgh");
        assert_eq!((budget.stream_bytes(), budget.connection_bytes()), (4, 4));
        drop(accepted);
        assert_eq!((budget.stream_bytes(), budget.connection_bytes()), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn timeout_and_cancellation_return_partial_permits_without_a_second_charge() {
        let budget = budget();
        let mut queue = SendQueue::default();
        let first = queue
            .charge(Bytes::from_static(b"abc"), deadline(), &budget, 4)
            .await
            .unwrap();
        let cut = deadline();
        let next = Bytes::from_static(b"de");
        assert_eq!(
            queue.charge(next.clone(), cut, &budget, 4).await,
            Err(Error::Timeout)
        );
        assert_eq!(Instant::now(), cut);
        tokio::select! {
            biased;
            result = queue.charge(next, deadline(), &budget, 4) => panic!("queue overrun: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert_eq!((budget.stream_bytes(), budget.connection_bytes()), (3, 3));
        let last = queue
            .charge(Bytes::from_static(b"f"), deadline(), &budget, 4)
            .await
            .unwrap();
        assert_eq!(budget.stream_bytes(), 4);
        drop((first, last));
        assert_eq!((budget.stream_bytes(), budget.connection_bytes()), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_full_duplex_stream_sharing_the_last_chunk_keeps_reply_credit() {
        let connection = Arc::new(AtomicUsize::new(0));
        let other = BodyBudget::new(connection.clone(), 4, 8, 4);
        let budget = BodyBudget::new(connection, 4, 8, 4);
        let _stalled = other.reserve(4).unwrap();
        let mut queue = SendQueue::default();
        assert_eq!(budget.outbound_chunk_bytes(), 2);
        let first = queue
            .charge(Bytes::from_static(b"ab"), deadline(), &budget, 4)
            .await
            .unwrap();
        let second = queue.charge(Bytes::from_static(b"cd"), deadline(), &budget, 4);
        tokio::pin!(second);
        tokio::select! {
            biased;
            result = &mut second => panic!("second half consumed reply credit: {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(budget.connection_bytes(), 6);
        let reply = budget.receive(Bytes::from_static(b"ab")).unwrap();
        assert_eq!(budget.connection_bytes(), 8);
        drop(first);
        let last = second.await.unwrap();
        assert_eq!(budget.connection_bytes(), 8);
        drop((last, reply));
        assert_eq!(budget.connection_bytes(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn aggregate_refusal_returns_queue_permits_without_advancing_time() {
        let budget = budget();
        let mut queue = SendQueue::default();
        let held = budget.reserve(1).unwrap();
        let start = Instant::now();
        let next = Bytes::from_static(b"abcd");
        assert_eq!(
            queue.charge(next.clone(), deadline(), &budget, 4).await,
            Err(Error::BodyTooLarge {
                observed: 5,
                maximum: 4
            })
        );
        assert_eq!(Instant::now(), start);
        assert_eq!(budget.stream_bytes(), 1);
        drop(held);
        let accepted = queue.charge(next, deadline(), &budget, 4).await.unwrap();
        assert_eq!(Instant::now(), start);
        drop(accepted);
        assert_eq!(budget.stream_bytes(), 0);
    }
}
