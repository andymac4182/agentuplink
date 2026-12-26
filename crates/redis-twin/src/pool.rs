//! A pre-opened pool. Lost sessions reduce capacity permanently, so the caller
//! can replace the pool according to its connection and verification policy.
use crate::{Error, Reply, Session, wire::Frame};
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
    ready: Semaphore,
    live: AtomicUsize,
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
            ready: Semaphore::new(size),
            live: AtomicUsize::new(size),
        })))
    }

    /// Number of surviving sessions including active leases.
    pub fn capacity(&self) -> usize {
        self.0.live.load(Ordering::Acquire)
    }

    pub fn available(&self) -> usize {
        self.0.ready.available_permits()
    }

    pub async fn lease(&self, deadline: Instant) -> Result<Lease, Error> {
        if Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        let permit = match self.0.ready.try_acquire() {
            Ok(permit) => permit,
            Err(_) => timeout_at(deadline, self.0.ready.acquire())
                .await
                .ok()
                .and_then(Result::ok)
                .ok_or(Error::NotDispatched)?,
        };
        if Instant::now() >= deadline {
            return Err(Error::NotDispatched);
        }
        // A return always publishes the idle socket before announcing its
        // permit. No cancellation point separates this pop from the lease.
        let session = self.0.idle.pop().expect("permit reserves an idle session");
        permit.forget();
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
        self.session
            .as_mut()
            .expect("active lease")
            .execute_with(args, deadline, project)
            .await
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
            self.pool.ready.add_permits(1);
        } else if self.pool.live.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.pool.ready.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Value;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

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
}
