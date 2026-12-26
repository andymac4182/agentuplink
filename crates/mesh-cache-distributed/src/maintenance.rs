//! Bounded, best-effort placement and hint refresh.
//!
//! One worker drives three independent futures. Placements own their work
//! until completion or cancellation, while hint refresh and heartbeat each
//! have at most one call in progress. No timer waits to fill a batch.
use std::{pin::pin, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, watch},
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};

/// Limits supplied by the cache. The queues provide their own admission bounds.
#[derive(Clone, Copy, Debug)]
pub struct Schedule {
    /// Maximum simultaneous placement tasks.
    pub concurrency: usize,
    /// Maximum ready hints per batch, clamped to the hint channel capacity.
    pub batch_size: usize,
    /// Time between heartbeats. The first heartbeat is due immediately.
    pub heartbeat_period: Duration,
    /// Per-operation budget, starting when the handler is called.
    pub deadline: Duration,
}

/// Application-specific maintenance. Handle results here. The runner never
/// retries a call, and may drop a future at its deadline. As for any async
/// worker, handlers must not block the executor.
pub trait Handler: Send + Sync + 'static {
    /// Owned payload, including any reservation for its bytes.
    type Work: Send + 'static;
    /// A refresh request. The runner reuses the batch allocation.
    type Hint: Send + Sync + 'static;

    /// Place one item, retaining its reservation until the operation ends.
    fn place(&self, item: Self::Work) -> impl Future<Output = ()> + Send;

    /// Refresh a FIFO batch of hints already available at dequeue time.
    fn advertise(&self, hints: &[Self::Hint]) -> impl Future<Output = ()> + Send;

    /// Publish a heartbeat independently of placement and hint progress.
    fn heartbeat(&self) -> impl Future<Output = ()> + Send;
}

async fn wait_for_stop(mut flag: watch::Receiver<bool>) {
    // Drop the watch guard before the worker observes completion.
    drop(flag.wait_for(|stop| *stop).await);
}

/// Run until the stop flag is set, its sender drops, or either input ends.
///
/// A graceful stop admits no new work once observed. A heartbeat and a batch
/// already started finish within their original budgets. Queued work is
/// discarded, and remaining placements are aborted and joined. Losing an
/// input queue ends the worker immediately. Cancelling the worker itself
/// drops the control futures and the join set aborts its children.
///
/// # Panics
///
/// Panics if the concurrency, heartbeat period, or deadline is zero.
pub async fn run<H: Handler>(
    handler: Arc<H>,
    mut work: mpsc::Receiver<H::Work>,
    mut hints: mpsc::Receiver<H::Hint>,
    stopped: watch::Receiver<bool>,
    schedule: Schedule,
) {
    assert!(schedule.concurrency > 0);
    assert!(!schedule.heartbeat_period.is_zero());
    assert!(!schedule.deadline.is_zero());

    let heartbeat_stop = stopped.clone();
    let hint_stop = stopped.clone();
    let heartbeats = async {
        let mut stop = pin!(wait_for_stop(heartbeat_stop));
        let mut ticks = interval(schedule.heartbeat_period);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => return Ok(()),
                _ = ticks.tick() => {
                    let _ = timeout(schedule.deadline, handler.heartbeat()).await;
                }
            }
        }
    };
    let advertisements = async {
        let mut stop = pin!(wait_for_stop(hint_stop));
        let limit = schedule.batch_size.clamp(1, hints.max_capacity());
        // The configured limit may be much larger than the ready set.
        // Let recv_many grow the reused buffer only as actual hints arrive.
        let mut batch = Vec::new();
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => return Ok(()),
                count = hints.recv_many(&mut batch, limit) => {
                    if count == 0 {
                        return Err(());
                    }
                    let _ = timeout(schedule.deadline, handler.advertise(&batch)).await;
                    batch.clear();
                }
            }
        }
    };
    let mut tasks = JoinSet::new();
    let placements = async {
        let mut stop = pin!(wait_for_stop(stopped));
        loop {
            tokio::select! {
                biased;
                _ = &mut stop => return Ok(()),
                _ = tasks.join_next(), if !tasks.is_empty() => {}
                next = work.recv(), if tasks.len() < schedule.concurrency => {
                    let Some(item) = next else { return Err(()) };
                    let handler = Arc::clone(&handler);
                    tasks.spawn(async move {
                        let _ = timeout(schedule.deadline, handler.place(item)).await;
                    });
                }
            }
        }
    };

    // Rotate which future gets the first poll. In particular, neither a slow
    // hint request nor an exhausted placement budget gates a heartbeat.
    let _ = tokio::try_join!(heartbeats, advertisements, placements);
    tasks.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{sync::oneshot, task::JoinHandle, time::advance};

    const DEADLINE: Duration = Duration::from_millis(500);
    const PERIOD: Duration = Duration::from_millis(100);
    const SOON: Duration = Duration::from_millis(10);

    // Keep a reply sender to stall only that operation. A dropped reply
    // receiver tells us the operation was actually cancelled.
    type Call<T> = (T, oneshot::Sender<()>);

    async fn call<T>(out: &mpsc::UnboundedSender<Call<T>>, value: T) {
        let (reply, wait) = oneshot::channel();
        out.send((value, reply)).unwrap();
        let _ = wait.await;
    }

    async fn next<T>(rx: &mut mpsc::UnboundedReceiver<Call<T>>) -> Call<T> {
        timeout(SOON, rx.recv()).await.unwrap().unwrap()
    }

    struct Probe {
        placements: mpsc::UnboundedSender<Call<u8>>,
        batches: mpsc::UnboundedSender<Call<Vec<u8>>>,
        beats: mpsc::UnboundedSender<Call<()>>,
    }

    impl Handler for Probe {
        type Work = (u8, Arc<()>);
        type Hint = u8;

        async fn place(&self, (value, reservation): Self::Work) {
            call(&self.placements, value).await;
            drop(reservation);
        }

        async fn advertise(&self, hints: &[u8]) {
            call(&self.batches, hints.to_vec()).await;
        }

        async fn heartbeat(&self) {
            call(&self.beats, ()).await;
        }
    }

    struct Worker {
        work: mpsc::Sender<(u8, Arc<()>)>,
        hints: mpsc::Sender<u8>,
        stop: watch::Sender<bool>,
        placements: mpsc::UnboundedReceiver<Call<u8>>,
        batches: mpsc::UnboundedReceiver<Call<Vec<u8>>>,
        beats: mpsc::UnboundedReceiver<Call<()>>,
        task: JoinHandle<()>,
    }

    fn start() -> Worker {
        let (work, receiver) = mpsc::channel(8);
        let (hints, ready) = mpsc::channel(8);
        let (stop, stopped) = watch::channel(false);
        let (place, placements) = mpsc::unbounded_channel();
        let (advertise, batches) = mpsc::unbounded_channel();
        let (heartbeat, beats) = mpsc::unbounded_channel();
        let probe = Arc::new(Probe {
            placements: place,
            batches: advertise,
            beats: heartbeat,
        });
        let schedule = Schedule {
            concurrency: 2,
            batch_size: 3,
            heartbeat_period: PERIOD,
            deadline: DEADLINE,
        };
        let task = tokio::spawn(run(probe, receiver, ready, stopped, schedule));
        Worker {
            work,
            hints,
            stop,
            placements,
            batches,
            beats,
            task,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sparse_hints_do_not_allocate_the_configured_channel_limit() {
        use std::sync::atomic::{AtomicBool, Ordering};

        struct Seen(AtomicBool);
        impl Handler for Seen {
            type Work = ();
            type Hint = [u8; 16];

            async fn place(&self, _: ()) {
                unreachable!()
            }
            async fn advertise(&self, hints: &[Self::Hint]) {
                assert_eq!(hints, &[[7; 16]]);
                assert!(!self.0.swap(true, Ordering::Relaxed));
            }
            async fn heartbeat(&self) {}
        }

        // A valid lazy Tokio channel, but this many hints cannot fit a Vec.
        let limit = usize::MAX / 16 + 1;
        let (_work, receiver) = mpsc::channel(1);
        let (hints, ready) = mpsc::channel(limit);
        hints.try_send([7; 16]).unwrap();
        drop(hints);
        let (_stop, stopped) = watch::channel(false);
        let seen = Arc::new(Seen(AtomicBool::new(false)));
        let schedule = Schedule {
            concurrency: 1,
            batch_size: limit,
            heartbeat_period: PERIOD,
            deadline: DEADLINE,
        };
        timeout(SOON, run(seen.clone(), receiver, ready, stopped, schedule))
            .await
            .unwrap();
        assert!(seen.0.load(Ordering::Relaxed));
    }

    #[tokio::test(start_paused = true)]
    async fn fifo_batches_and_heartbeats_make_independent_progress() {
        let mut w = start();
        let (_, first_tick) = next(&mut w.beats).await;
        for n in 1..=4 {
            w.hints.try_send(n).unwrap();
        }
        let (first, first_batch) = next(&mut w.batches).await;
        assert_eq!(first, [1, 2, 3]);
        first_batch.send(()).unwrap();
        let (tail, last_batch) = next(&mut w.batches).await;
        assert_eq!(tail, [4]);

        // A late tick can run immediately, but missed periods cannot burst.
        advance(3 * PERIOD + PERIOD / 2).await;
        first_tick.send(()).unwrap();
        let (_, second_tick) = next(&mut w.beats).await;
        second_tick.send(()).unwrap();
        tokio::task::yield_now().await;
        assert!(w.beats.is_empty());
        assert!(!last_batch.is_closed());

        w.stop.send(true).unwrap();
        last_batch.send(()).unwrap();
        timeout(SOON, w.task).await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn timed_out_placements_free_capacity_and_shutdown_joins_children() {
        let mut w = start();
        let reservation = Arc::new(());
        for n in 0..5 {
            w.work.try_send((n, reservation.clone())).unwrap();
        }
        let (one, a) = next(&mut w.placements).await;
        let (two, b) = next(&mut w.placements).await;
        let (_, tick) = next(&mut w.beats).await;
        assert_eq!(one + two, 1);
        assert_eq!(w.work.capacity(), 5);
        assert!(w.placements.is_empty());
        advance(DEADLINE + SOON).await;
        let (three, c) = next(&mut w.placements).await;
        let (four, d) = next(&mut w.placements).await;
        assert_eq!(three + four, 5);
        assert!(a.is_closed() && b.is_closed() && tick.is_closed());
        let (_, beat) = next(&mut w.beats).await;
        w.stop.send(true).unwrap();
        beat.send(()).unwrap();
        timeout(SOON, w.task).await.unwrap().unwrap();
        assert!(c.is_closed() && d.is_closed());
        assert!(w.placements.is_empty());
        assert_eq!(Arc::strong_count(&reservation), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn stop_keeps_original_deadlines_and_admits_no_more_hints() {
        let mut w = start();
        w.hints.try_send(1).unwrap();
        let (_, batch) = next(&mut w.batches).await;
        let (_, beat) = next(&mut w.beats).await;
        advance(DEADLINE / 2).await;
        w.hints.try_send(2).unwrap();
        w.stop.send(true).unwrap();
        tokio::task::yield_now().await;
        assert!(!batch.is_closed() && !beat.is_closed());
        timeout(DEADLINE / 2 + SOON, w.task).await.unwrap().unwrap();
        assert!(batch.is_closed() && beat.is_closed());
        assert!(w.batches.is_empty() && w.beats.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn closed_hint_queue_cancels_stalled_work_and_control_calls() {
        let mut w = start();
        w.work.try_send((1, Arc::new(()))).unwrap();
        let (_, job) = next(&mut w.placements).await;
        let (_, beat) = next(&mut w.beats).await;
        drop(w.hints);
        timeout(SOON, w.task).await.unwrap().unwrap();
        assert!(job.is_closed() && beat.is_closed());
        assert!(w.work.is_closed());
    }

    #[tokio::test(start_paused = true)]
    async fn stop_before_first_poll_drops_queued_work_without_starting() {
        let w = start();
        w.work.try_send((1, Arc::new(()))).unwrap();
        w.hints.try_send(1).unwrap();
        w.stop.send(true).unwrap();
        timeout(SOON, w.task).await.unwrap().unwrap();
        assert!(w.placements.is_empty() && w.batches.is_empty() && w.beats.is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn abort_drops_active_controls_and_aborts_placement() {
        let mut w = start();
        w.work.try_send((1, Arc::new(()))).unwrap();
        w.hints.try_send(1).unwrap();
        let (_, mut job) = next(&mut w.placements).await;
        let (_, batch) = next(&mut w.batches).await;
        let (_, beat) = next(&mut w.beats).await;
        w.task.abort();
        assert!(w.task.await.unwrap_err().is_cancelled());
        // Unlike graceful shutdown the runtime can still be dropping the
        // aborted child after the parent has been joined.
        timeout(SOON, job.closed()).await.unwrap();
        assert!(batch.is_closed() && beat.is_closed());
        assert!(w.hints.is_closed() && w.work.is_closed());
    }
}
