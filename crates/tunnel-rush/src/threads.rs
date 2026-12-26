//! Threads for handshakes alone (M6-C971).
//!
//! A handshake holds its thread for a millisecond. On the threads that also
//! carry calls, every call waits for each handshake in front of it. On threads
//! of their own with less right to the processor, handshakes take what the
//! calls leave, and a rush of joins no longer holds up those who are there.

use std::{
    io,
    pin::Pin,
    sync::{
        OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
};

use tokio::{
    runtime::{Builder, Handle, Runtime},
    task::JoinHandle,
};

/// How much less right to the processor they have (`nice`). With 5 they get
/// about a quarter of a processor that is full, so they always go on.
#[cfg(target_os = "linux")]
const NICE: i32 = 5;

/// Never dropped, because a runtime can't be dropped inside another.
static THREADS: OnceLock<Runtime> = OnceLock::new();

/// Give the handshakes of this process so many threads. Without this call they
/// run where they are asked for, as in a program that embeds the relay.
///
/// # Errors
/// When the system starts no more threads.
pub fn start(count: usize) -> io::Result<()> {
    if THREADS.get().is_some() {
        return Ok(());
    }
    let runtime = Builder::new_multi_thread()
        .worker_threads(count)
        .thread_name("handshakes")
        .on_thread_start(step_back)
        .enable_all()
        .build()?;
    // Another caller may have been first; its runtime counts then.
    if let Err(late) = THREADS.set(runtime) {
        late.shutdown_background();
    }
    Ok(())
}

/// On Linux this is for the thread alone. Elsewhere it would be for the whole
/// process, so there the threads are equal.
fn step_back() {
    #[cfg(target_os = "linux")]
    let _ = rustix::process::setpriority_process(Some(rustix::thread::gettid()), NICE);
}

/// Set once the runtimes that connections go home to are about to end.
static ENDED: AtomicBool = AtomicBool::new(false);

/// Say so before the process ends its runtime. A connection's timers are that
/// runtime's, and a turn of its handshake after the end would panic. What is
/// left of such connections is dropped at their next turn.
pub fn end() {
    ENDED.store(true, Ordering::Release);
}

/// Where handshakes run, if they have threads of their own.
#[must_use]
pub fn handle() -> Option<&'static Handle> {
    THREADS.get().map(Runtime::handle)
}

/// Run a part of a handshake on its threads. It ends when the caller gives up.
pub async fn apart<T: Send + 'static>(work: impl Future<Output = T> + Send + 'static) -> T {
    match handle() {
        Some(threads) => Apart(threads.spawn(work)).await,
        None => work.await,
    }
}

struct Apart<T>(JoinHandle<T>);

impl<T> Future for Apart<T> {
    type Output = T;

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<T> {
        Pin::new(&mut self.0).poll(context).map(|done| match done {
            Ok(done) => done,
            // Nothing else cancels it, and the threads never end.
            Err(error) => std::panic::resume_unwind(error.into_panic()),
        })
    }
}

impl<T> Drop for Apart<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub type Task = Pin<Box<dyn Future<Output = ()> + Send>>;

/// A connection's own task, whose first turns do its handshake and all others
/// carry calls.
pub struct FirstTurns<F> {
    /// The task, and what starts it at home.
    task: Option<(Task, F)>,
    left: u32,
}

/// A handshake takes a QUIC connection three or four turns. One more than it
/// needs costs nothing but its place.
const TURNS: u32 = 6;

impl<F: FnOnce(Task) + Send + Unpin + 'static> FirstTurns<F> {
    /// Start `task` on the threads for handshakes, and hand it to `home` to be
    /// started there after its first turns.
    pub fn spawn(task: Task, home: F) {
        match handle() {
            Some(threads) => {
                threads.spawn(Self {
                    task: Some((task, home)),
                    left: TURNS,
                });
            }
            None => home(task),
        }
    }
}

impl<F: FnOnce(Task) + Unpin> Future for FirstTurns<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<()> {
        let Some((task, _)) = &mut self.task else {
            return Poll::Ready(());
        };
        if ENDED.load(Ordering::Acquire) {
            return Poll::Ready(());
        }
        if task.as_mut().poll(context).is_ready() {
            return Poll::Ready(());
        }
        self.left -= 1;
        if self.left > 0 {
            return Poll::Pending;
        }
        if let Some((task, home)) = self.task.take() {
            // Its first turn there asks to be woken there.
            home(task);
        }
        Poll::Ready(())
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use tokio::sync::oneshot;

    use super::*;

    fn here() -> String {
        std::thread::current().name().unwrap_or_default().to_owned()
    }

    /// One test, because the threads are the process's.
    #[tokio::test]
    async fn handshakes_run_apart_and_connections_come_home() {
        assert!(handle().is_none());
        assert_ne!(apart(async { here() }).await, "handshakes");
        start(1).expect("threads");
        start(4).expect("no more threads");
        assert_eq!(handle().expect("threads").metrics().num_workers(), 1);
        assert_eq!(apart(async { here() }).await, "handshakes");
        #[cfg(target_os = "linux")]
        {
            let nice = || async {
                let this = Some(rustix::thread::gettid());
                rustix::process::getpriority_process(this).expect("a priority")
            };
            assert_eq!(apart(nice()).await, NICE);
            assert_eq!(nice().await, 0);
        }

        // A caller that gives up ends the work.
        let (held, ended) = oneshot::channel::<()>();
        let work = apart(async move {
            let _held = held;
            std::future::pending::<()>().await;
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(20), work)
                .await
                .is_err()
        );
        assert!(ended.await.is_err());

        // A panic reaches the caller.
        let failed = tokio::spawn(apart(async { panic!("on purpose") })).await;
        assert!(failed.expect_err("a panic").is_panic());

        // The first turns are apart and all others at home.
        let (turns, seen) = mpsc::channel();
        let (done, all) = oneshot::channel();
        let mut done = Some(done);
        let mut left = TURNS + 3;
        let task = std::future::poll_fn(move |context| {
            turns.send(here()).expect("a turn");
            left -= 1;
            if left == 0 {
                let _ = done.take().expect("once").send(());
                return Poll::Ready(());
            }
            context.waker().wake_by_ref();
            Poll::Pending
        });
        let home = Handle::current();
        FirstTurns::spawn(Box::pin(task), move |task| drop(home.spawn(task)));
        all.await.expect("all turns");
        let seen: Vec<_> = seen.iter().map(|name| name == "handshakes").collect();
        assert_eq!(seen, [vec![true; TURNS as usize], vec![false; 3]].concat());

        // After the end a connection has no more turns.
        end();
        let (turn, ended) = oneshot::channel();
        let task = async move { turn.send(()).expect("a receiver") };
        FirstTurns::spawn(Box::pin(task), drop);
        assert!(ended.await.is_err());
    }
}
