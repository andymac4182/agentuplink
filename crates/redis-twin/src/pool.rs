//! A pre-opened pool. Lost sessions reduce capacity permanently, so the caller
//! can replace the pool according to its connection and verification policy.
use crate::{Error, Reply, Session, slots::Slots, wire::Frame};
use crossbeam_queue::ArrayQueue;
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    sync::Semaphore,
    time::{Instant, timeout_at},
};

struct Storage {
    idle: ArrayQueue<Box<Session>>,
    ready: Ready,
    live: AtomicUsize,
}

// Uncontended returns need only the slot counter. Keep the original
// admission path for pools too large for its packed occupancy field.
enum Ready {
    Counted(Slots),
    Large(Semaphore),
}

fn before(deadline: Instant) -> Result<(), Error> {
    if Instant::now() >= deadline {
        Err(Error::NotDispatched)
    } else {
        Ok(())
    }
}

#[derive(Clone)]
pub struct Pool(Arc<Storage>);

/// Holds a physical socket across multiple operations, including a write and
/// its WAIT. Dropping a clean lease returns it to the pool synchronously.
pub struct Lease {
    pool: Arc<Storage>,
    session: Option<Box<Session>>,
}

impl Pool {
    pub fn new(sessions: Vec<Session>) -> Result<Self, Error> {
        let size = sessions.len();
        if size == 0 || size > Semaphore::MAX_PERMITS || sessions.iter().any(|s| !s.is_reusable()) {
            return Err(Error::NotDispatched);
        }
        let idle = ArrayQueue::new(size);
        for session in sessions {
            idle.push(Box::new(session))
                .map_err(|_| Error::NotDispatched)?;
        }
        Ok(Self(Arc::new(Storage {
            idle,
            ready: if size <= Slots::MAX_CAPACITY {
                Ready::Counted(Slots::new(size))
            } else {
                Ready::Large(Semaphore::new(size))
            },
            live: AtomicUsize::new(size),
        })))
    }

    /// Number of surviving sessions including active leases.
    pub fn capacity(&self) -> usize {
        self.0.live.load(Ordering::Acquire)
    }

    /// Idle sessions left after accounting for waiting callers. This is a
    /// snapshot and does not reserve a session.
    pub fn available(&self) -> usize {
        match &self.0.ready {
            Ready::Counted(slots) => slots.available(),
            Ready::Large(ready) => ready.available_permits(),
        }
    }

    /// The deadline bounds checkout. Each command has its own deadline.
    /// Reuse the same deadline for all steps to bound the whole sequence.
    pub async fn lease(&self, deadline: Instant) -> Result<Lease, Error> {
        match &self.0.ready {
            Ready::Counted(slots) => {
                // Check the clock only once on uncontended checkout. A late
                // permit returns its credit without removing an idle socket.
                let permit = match slots.try_reserve()? {
                    Some(p) => p,
                    None => {
                        before(deadline)?;
                        slots.reserve(deadline).await?
                    }
                };
                before(deadline)?;
                permit.transfer();
            }
            Ready::Large(ready) => {
                before(deadline)?;
                let permit = match ready.try_acquire() {
                    Ok(permit) => permit,
                    Err(_) => timeout_at(deadline, ready.acquire())
                        .await
                        .ok()
                        .and_then(Result::ok)
                        .ok_or(Error::NotDispatched)?,
                };
                before(deadline)?;
                permit.forget();
            }
        }
        // A return always publishes the idle socket before releasing the
        // credit. No cancellation point separates the transfer from the pop.
        let session = self.0.idle.pop().expect("permit reserves an idle session");
        Ok(Lease {
            pool: self.0.clone(),
            session: Some(session),
        })
    }

    /// One independent operation. Use a lease for connection-affine sequences.
    pub async fn execute(&self, args: &[Vec<u8>], deadline: Instant) -> Reply {
        self.execute_args(args, deadline).await
    }

    pub async fn execute_args<A: AsRef<[u8]>>(&self, args: &[A], deadline: Instant) -> Reply {
        if !crate::independent(args) {
            return Err(Error::NotDispatched);
        }
        self.lease(deadline)
            .await?
            .execute_args(args, deadline)
            .await
    }
}

impl Lease {
    pub async fn execute(&mut self, args: &[Vec<u8>], deadline: Instant) -> Reply {
        self.execute_args(args, deadline).await
    }

    pub async fn execute_args<A: AsRef<[u8]>>(&mut self, args: &[A], deadline: Instant) -> Reply {
        self.execute_with(args, deadline, |frame| frame.into_owned())
            .await
    }

    pub async fn execute_with<A: AsRef<[u8]>, T>(
        &mut self,
        args: &[A],
        deadline: Instant,
        project: impl FnOnce(Frame<'_>) -> T,
    ) -> Result<T, Error> {
        self.session_mut()
            .execute_with(args, deadline, project)
            .await
    }

    pub(crate) fn session_mut(&mut self) -> &mut Session {
        self.session.as_mut().expect("active lease")
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let session = self.session.take().expect("active lease");
        if session.is_reusable() {
            assert!(
                self.pool.idle.push(session).is_ok(),
                "returning a leased slot"
            );
            match &self.pool.ready {
                Ready::Counted(slots) => slots.release(),
                Ready::Large(ready) => ready.add_permits(1),
            }
        } else if self.pool.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            // A retired session keeps its credit permanently. When no
            // sessions survive, nobody in line can make progress.
            match &self.pool.ready {
                Ready::Counted(slots) => slots.close(),
                Ready::Large(ready) => ready.close(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Value;
    use std::{future::poll_fn, pin::Pin, task::Poll, time::Duration};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

    fn until() -> Instant {
        Instant::now() + Duration::from_secs(10)
    }

    #[tokio::test(start_paused = true)]
    async fn lease_timeout_preserves_capacity() {
        let (client, _server) = duplex(128);
        let pool = Pool::new(vec![Session::new(client)]).unwrap();
        let lease = pool.lease(until()).await.unwrap();
        assert_eq!(pool.available(), 0);
        assert!(matches!(
            pool.lease(until()).await,
            Err(Error::NotDispatched)
        ));
        drop(lease);
        assert_eq!(pool.capacity(), 1);
        assert!(pool.lease(until()).await.is_ok());
        assert_eq!(pool.available(), 1);
    }

    #[tokio::test]
    async fn cancelled_exchange_retires_one_socket_and_wakes_last_waiter() {
        let (client, mut server) = duplex(64);
        let pool = Pool::new(vec![Session::new(client)]).unwrap();
        let mut lease = pool.lease(until()).await.unwrap();
        let waiting = pool.clone();
        let waiter = tokio::spawn(async move { waiting.lease(until()).await });
        {
            let command = lease.execute_args(&[b"PING"], until());
            tokio::pin!(command);
            let mut request = [0; 14];
            tokio::select! {
                _ = &mut command => panic!("no response"),
                _ = server.read_exact(&mut request) => assert_eq!(&request, b"*1\r\n$4\r\nPING\r\n"),
            }
        }
        drop(lease);
        assert!(matches!(waiter.await.unwrap(), Err(Error::NotDispatched)));
        assert_eq!(pool.capacity(), 0);
        assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn transaction_response_does_not_return_a_dirty_session() {
        let (a, mut server) = duplex(64);
        let (b, _other) = duplex(64);
        let pool = Pool::new(vec![Session::new(a), Session::new(b)]).unwrap();
        let mut lease = pool.lease(until()).await.unwrap();
        let (reply, ()) = tokio::join!(lease.execute_args(&[b"MULTI"], until()), async {
            let mut request = [0; 15];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"*1\r\n$5\r\nMULTI\r\n");
            server.write_all(b"+OK\r\n").await.unwrap();
        });
        assert_eq!(reply, Ok(Value::Simple(b"OK".to_vec())));
        drop(lease);
        assert_eq!(pool.capacity(), 1);
        assert_eq!(pool.available(), 1);
    }

    const SET: [&[u8]; 3] = [b"SET", b"k", b"v"];
    const WAIT: [&[u8]; 3] = [b"WAIT", b"1", b"5"];
    const SET_BYTES: &[u8] = b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n";
    const WAIT_BYTES: &[u8] = b"*3\r\n$4\r\nWAIT\r\n$1\r\n1\r\n$1\r\n5\r\n";

    async fn expect_request(peer: &mut DuplexStream, wire: &[u8]) {
        let mut got = vec![0; wire.len()];
        timeout_at(until(), peer.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, wire);
    }

    async fn write_ok(lease: &mut Lease, peer: &mut DuplexStream, end: Instant) {
        let (answer, ()) = tokio::join!(
            lease.execute_with(&SET, end, |frame| frame == Frame::Simple(b"OK")),
            async {
                expect_request(peer, SET_BYTES).await;
                peer.write_all(b"+OK\r\n").await.unwrap();
            }
        );
        assert_eq!(answer, Ok(true));
    }

    async fn pending<F: Future>(mut request: Pin<&mut F>) {
        poll_fn(|cx| {
            assert!(request.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
    }

    #[tokio::test(start_paused = true)]
    async fn wait_follows_the_write_on_one_lease_even_when_another_socket_is_idle() {
        let (a, mut first) = duplex(64);
        let (b, mut other) = duplex(64);
        let pool = Pool::new(vec![Session::new(a), Session::new(b)]).unwrap();
        let end = until();
        assert_eq!(
            pool.execute_args(&WAIT, end).await,
            Err(Error::NotDispatched)
        );
        let mut lease = pool.lease(end).await.unwrap();
        write_ok(&mut lease, &mut first, end).await;
        // No frame was sent. The previous SET still succeeded.
        assert_eq!(
            lease.execute_args(&WAIT, Instant::now()).await,
            Err(Error::NotDispatched)
        );
        let (wait, ping, (), ()) = tokio::join!(
            lease.execute_args(&WAIT, end),
            pool.execute_args(&[b"PING"], end),
            async {
                expect_request(&mut first, WAIT_BYTES).await;
                first.write_all(b":0\r\n").await.unwrap();
            },
            async {
                expect_request(&mut other, b"*1\r\n$4\r\nPING\r\n").await;
                other.write_all(b"+PONG\r\n").await.unwrap();
            },
        );
        // A complete zero is a real result, even without an acknowledgement.
        assert_eq!(wait, Ok(Value::Integer(0)));
        assert_eq!(ping, Ok(Value::Simple(b"PONG".to_vec())));
        assert_eq!(pool.available(), 1);
        drop(lease);
        assert_eq!(pool.available(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn incomplete_wait_retires_its_socket_without_retrying_either_command() {
        for cancel in [false, true] {
            let (a, mut first) = duplex(64);
            let (b, mut other) = duplex(64);
            let pool = Pool::new(vec![Session::new(a), Session::new(b)]).unwrap();
            let end = Instant::now() + Duration::from_millis(50);
            let mut lease = pool.lease(end).await.unwrap();
            write_ok(&mut lease, &mut first, end).await;
            let mut wait = Box::pin(lease.execute_args(&WAIT, end));
            pending(wait.as_mut()).await;
            expect_request(&mut first, WAIT_BYTES).await;
            first.write_all(b":1\r").await.unwrap();
            pending(wait.as_mut()).await;
            if cancel {
                drop(wait);
            } else {
                assert_eq!(wait.await, Err(Error::OutcomeUnknown));
                assert!(Instant::now() >= end);
            }
            assert_eq!(
                timeout_at(until(), first.read(&mut [0]))
                    .await
                    .unwrap()
                    .unwrap(),
                0
            );
            assert_eq!(
                lease.execute_args(&WAIT, until()).await,
                Err(Error::NotDispatched)
            );
            drop(lease);
            assert_eq!((pool.capacity(), pool.available()), (1, 1));
            // The survivor's very first command is the one we give it.
            let mut survivor = pool.lease(until()).await.unwrap();
            let (answer, ()) = tokio::join!(survivor.execute_args(&[b"PING"], until()), async {
                expect_request(&mut other, b"*1\r\n$4\r\nPING\r\n").await;
                other.write_all(b"+PONG\r\n").await.unwrap();
            });
            assert_eq!(answer, Ok(Value::Simple(b"PONG".to_vec())));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_lost_set_reply_never_sends_wait_or_migrates_old_waiters() {
        let (a, mut first) = duplex(64);
        let pool = Pool::new(vec![Session::new(a)]).unwrap();
        let mut lease = pool.lease(until()).await.unwrap();
        let mut waiter = Box::pin(pool.lease(until()));
        pending(waiter.as_mut()).await;

        let (b, mut other) = duplex(64);
        let replacement = Pool::new(vec![Session::new(b)]).unwrap();
        let end = Instant::now() + Duration::from_millis(50);
        let (write, ()) = tokio::join!(
            lease.execute_args(&SET, end),
            expect_request(&mut first, SET_BYTES)
        );
        assert_eq!(write, Err(Error::OutcomeUnknown));
        assert_eq!(
            lease.execute_args(&WAIT, until()).await,
            Err(Error::NotDispatched)
        );
        assert_eq!(
            timeout_at(until(), first.read(&mut [0]))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let now = Instant::now();
        drop(lease);
        assert!(matches!(waiter.await, Err(Error::NotDispatched)));
        assert_eq!(Instant::now(), now);
        assert_eq!((pool.capacity(), pool.available()), (0, 0));
        assert_eq!(replacement.available(), 1);
        let mut next = replacement.lease(until()).await.unwrap();
        write_ok(&mut next, &mut other, until()).await;
    }

    #[tokio::test(start_paused = true)]
    async fn expired_checkout_and_cancelled_head_leave_the_next_caller_first() {
        let (a, _peer) = duplex(64);
        let pool = Pool::new(vec![Session::new(a)]).unwrap();
        let now = Instant::now();
        assert!(matches!(pool.lease(now).await, Err(Error::NotDispatched)));
        assert_eq!(pool.available(), 1);
        let held = pool.lease(until()).await.unwrap();
        let mut first = Box::pin(pool.lease(until()));
        let mut second = Box::pin(pool.lease(until()));
        pending(first.as_mut()).await;
        pending(second.as_mut()).await;
        drop(held);
        assert_eq!(pool.available(), 0);
        drop(first);
        let mut newcomer = Box::pin(pool.lease(until()));
        pending(newcomer.as_mut()).await;
        let next = second.await.unwrap();
        pending(newcomer.as_mut()).await;
        drop(next);
        drop(newcomer.await.unwrap());
        assert_eq!(pool.available(), 1);
        assert_eq!(Instant::now(), now);
    }
}
