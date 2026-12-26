//! The control loop on an invented socket, with a paused clock.

use std::{
    cell::{Cell, RefCell},
    time::Duration,
};

use tokio::time::advance;

use super::*;
use crate::{
    Snapshot,
    shared::Process,
    state::{Handover, LONG_LINK},
};

const MS: Duration = Duration::from_millis(1);
const KIB: u64 = 1024;

struct Fake {
    cubic: Cell<bool>,
    sample: Cell<Option<Sample>>,
    sets_work: Cell<bool>,
    lookups: Cell<u32>,
    sets: RefCell<Vec<Algorithm>>,
}

impl Fake {
    fn new(min_rtt: Option<Duration>) -> Self {
        Self {
            cubic: Cell::new(true),
            sample: Cell::new(Some(Sample {
                min_rtt,
                rtt: min_rtt.unwrap_or_default(),
                cwnd: 10,
                ssthresh: None,
                open: true,
                packets: Default::default(),
            })),
            sets_work: Cell::new(true),
            lookups: Cell::new(0),
            sets: RefCell::default(),
        }
    }

    fn lose(&self, ssthresh: Option<u32>, open: bool) {
        let sample = self.sample.get().unwrap();
        self.sample.set(Some(Sample {
            ssthresh,
            open,
            ..sample
        }));
    }
}

impl Link for Fake {
    fn is_cubic(&self) -> io::Result<bool> {
        Ok(self.cubic.get())
    }

    fn set(&self, algorithm: Algorithm) -> io::Result<()> {
        self.sets.borrow_mut().push(algorithm);
        if !self.sets_work.get() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        self.cubic.set(algorithm == Algorithm::Cubic);
        Ok(())
    }

    fn lookup(&self, _: &mut Option<Request>) -> io::Result<Sample> {
        self.lookups.set(self.lookups.get() + 1);
        self.sample.get().ok_or(io::ErrorKind::NotFound.into())
    }
}

/// A process of its own, so that tests cannot disturb each other.
fn process() -> &'static Process {
    let process: &'static Process = Box::leak(Box::new(Process::new()));
    process.usable.set(true).unwrap();
    process
}

struct Socket {
    link: Fake,
    control: Control,
    shared: Arc<Shared>,
}

impl Socket {
    fn on(process: &'static Process, link: Fake) -> Self {
        let shared = Arc::new(Shared::new(process, LONG_LINK));
        Self {
            link,
            control: Control::new(shared.clone()),
            shared,
        }
    }

    fn new(link: Fake) -> Self {
        Self::on(process(), link)
    }

    /// A socket that is on Reno.
    fn started() -> Self {
        let mut socket = Self::new(Fake::new(Some(200 * MS)));
        socket.control.heard = true;
        socket.write(KIB);
        assert_eq!(socket.control.state, State::Reno);
        socket
    }

    fn write(&mut self, bytes: u64) {
        let going_on = self.control.before_write(&self.link);
        assert_eq!(going_on, !self.control.state.is_final());
        self.control.written += bytes;
    }

    /// Write enough, wait long enough, and write again.
    async fn next_sample(&mut self) {
        self.write(256 * KIB);
        advance(500 * MS).await;
        self.write(KIB);
    }

    fn counts(&self) -> Vec<(&'static str, u64)> {
        let Snapshot {
            results,
            handovers,
            undos,
            active,
            lookups_failed,
            sets_failed,
        } = self.shared.snapshot();
        let rest = [
            ("undos", undos),
            ("active", active),
            ("lookups_failed", lookups_failed),
            ("sets_failed", sets_failed),
        ];
        results
            .into_iter()
            .chain(handovers)
            .chain(rest)
            .filter(|(_, count)| *count > 0)
            .collect()
    }
}

#[tokio::test(start_paused = true)]
async fn the_check_waits_for_the_first_write_after_the_first_read() {
    let mut socket = Socket::new(Fake::new(Some(50 * MS)));
    socket.write(500);
    socket.write(500);
    assert_eq!(socket.link.lookups.get(), 0);
    socket.control.heard = true;
    socket.write(500);
    assert_eq!(*socket.link.sets.borrow(), [Algorithm::Reno]);
    assert_eq!(socket.counts(), [("reno", 1), ("active", 1)]);
    // Dropping the socket takes it out of the gauge.
    socket.control = Control::new(socket.shared.clone());
    assert_eq!(socket.counts(), [("reno", 1)]);
}

#[tokio::test(start_paused = true)]
async fn a_socket_that_does_not_fit_is_left_alone() {
    let refused = |link: Fake, change: fn(&Fake)| {
        change(&link);
        let mut socket = Socket::new(link);
        socket.control.heard = true;
        socket.write(1);
        socket.write(1);
        assert!(socket.control.state.is_final());
        (socket.counts(), socket.link.sets.take())
    };
    let long = || Fake::new(Some(200 * MS));
    assert_eq!(
        refused(Fake::new(Some(49 * MS)), |_| ()),
        (vec![("short_rtt", 1)], vec![])
    );
    assert_eq!(
        refused(long(), |link| link.cubic.set(false)),
        (vec![("not_cubic", 1)], vec![])
    );
    assert_eq!(
        refused(long(), |link| link.lose(Some(20), true)),
        (vec![("finite_ssthresh", 1)], vec![])
    );
    assert_eq!(
        refused(long(), |link| link.sample.set(None)),
        (vec![("lookup_failed", 1), ("lookups_failed", 1)], vec![])
    );
    assert_eq!(
        refused(long(), |link| link.sets_work.set(false)),
        (
            vec![("set_failed", 1), ("sets_failed", 1)],
            vec![Algorithm::Reno]
        )
    );
}

#[tokio::test(start_paused = true)]
async fn a_missing_round_trip_is_asked_for_again_within_limits() {
    let mut socket = Socket::new(Fake::new(None));
    socket.control.heard = true;
    socket.write(KIB);
    // A write that the socket did not take is no new try.
    socket.write(0);
    let before = socket.link.lookups.get();
    socket.write(0);
    assert_eq!(socket.link.lookups.get(), before);
    // It appears later.
    socket.write(KIB);
    let sample = Fake::new(Some(200 * MS)).sample.get();
    socket.link.sample.set(sample);
    socket.write(KIB);
    assert_eq!(socket.control.state, State::Reno);

    // It never appears: stop after 64 KiB, or after 16 lookups.
    for (size, lookups) in [(16 * KIB, 5), (1, 16)] {
        let mut socket = Socket::new(Fake::new(None));
        socket.control.heard = true;
        for _ in 0..100 {
            socket.write(size);
        }
        assert_eq!(socket.link.lookups.get(), lookups);
        assert_eq!(socket.counts(), [("no_rtt", 1)]);
    }
}

#[tokio::test(start_paused = true)]
async fn samples_need_both_time_and_output() {
    let mut socket = Socket::started();
    advance(499 * MS).await;
    socket.write(256 * KIB);
    socket.write(1);
    assert_eq!(socket.link.lookups.get(), 1, "too early");
    advance(MS).await;
    socket.write(1);
    assert_eq!(socket.link.lookups.get(), 2);
    advance(3_600_000 * MS).await;
    socket.write(255 * KIB);
    socket.write(1);
    assert_eq!(socket.link.lookups.get(), 2, "too little output");
    // The long pause alone does not send the socket back.
    socket.write(2 * KIB);
    socket.write(1);
    assert_eq!(socket.link.lookups.get(), 3);
    assert_eq!(socket.control.state, State::Reno);
}

#[tokio::test(start_paused = true)]
async fn a_confirmed_loss_returns_to_cubic() {
    let mut socket = Socket::started();
    socket.link.lose(Some(80), false);
    socket.next_sample().await;
    assert!(matches!(socket.control.state, State::LossSeen(_)));
    socket.link.lose(Some(80), true);
    // From here a small write is enough, but it still waits for a second.
    advance(500 * MS).await;
    socket.write(1);
    assert!(matches!(socket.control.state, State::LossSeen(_)));
    advance(500 * MS).await;
    socket.write(1);
    assert_eq!(socket.control.state, State::Cubic(Handover::Loss));
    assert_eq!(
        *socket.link.sets.borrow(),
        [Algorithm::Reno, Algorithm::Cubic]
    );
    assert_eq!(socket.counts(), [("reno", 1), ("loss", 1)]);
    let lookups = socket.link.lookups.get();
    advance(60_000 * MS).await;
    socket.write(1024 * KIB);
    assert_eq!(socket.link.lookups.get(), lookups);
}

#[tokio::test(start_paused = true)]
async fn a_loss_that_the_kernel_takes_back_keeps_reno() {
    let mut socket = Socket::started();
    socket.link.lose(Some(80), false);
    socket.next_sample().await;
    socket.link.lose(None, true);
    advance(500 * MS).await;
    socket.write(1);
    assert_eq!(socket.control.state, State::Reno);
    assert_eq!(*socket.link.sets.borrow(), [Algorithm::Reno]);
    assert_eq!(socket.counts(), [("reno", 1), ("undos", 1), ("active", 1)]);
}

#[tokio::test(start_paused = true)]
async fn lookups_that_stop_working_return_to_cubic() {
    let mut socket = Socket::started();
    let sample = socket.link.sample.take();
    socket.next_sample().await;
    socket.next_sample().await;
    // One good sample starts the count again.
    socket.link.sample.set(sample);
    socket.next_sample().await;
    socket.link.sample.set(None);
    socket.next_sample().await;
    socket.next_sample().await;
    assert_eq!(socket.control.state, State::Reno);
    socket.next_sample().await;
    assert_eq!(socket.control.state, State::Cubic(Handover::SampleFailed));
    assert_eq!(
        socket.counts(),
        [("reno", 1), ("sample_failed", 1), ("lookups_failed", 5)]
    );
}

#[tokio::test(start_paused = true)]
async fn a_socket_that_gets_no_sample_returns_to_cubic() {
    let mut socket = Socket::started();
    let use_up = |socket: &Socket| {
        while socket.shared.process.take_sample(Instant::now()) {}
    };
    socket.write(256 * KIB);
    for _ in 0..14 {
        advance(1_000 * MS).await;
        use_up(&socket);
        socket.write(KIB);
        assert_eq!(socket.control.state, State::Reno);
    }
    advance(1_000 * MS).await;
    use_up(&socket);
    socket.write(KIB);
    assert_eq!(socket.link.lookups.get(), 1);
    assert_eq!(socket.counts(), [("reno", 1), ("stale", 1)]);
}

#[tokio::test(start_paused = true)]
async fn a_failed_return_is_tried_again_and_stops_new_use() {
    let mut socket = Socket::started();
    socket.link.sets_work.set(false);
    socket.link.lose(Some(80), true);
    socket.next_sample().await;
    advance(1_000 * MS).await;
    socket.write(1);
    assert!(matches!(
        socket.control.state,
        State::HandoverFailed(Handover::Loss, _)
    ));
    assert_eq!(
        socket.counts(),
        [("reno", 1), ("active", 1), ("sets_failed", 1)]
    );

    let mut later = Socket::on(socket.shared.process, Fake::new(Some(200 * MS)));
    later.control.heard = true;
    later.write(1);
    assert_eq!(later.counts(), [("unsupported", 1)]);
    assert!(later.link.sets.borrow().is_empty());

    // At most one try a second.
    advance(999 * MS).await;
    socket.write(1);
    assert_eq!(socket.link.sets.borrow().len(), 2);
    advance(MS).await;
    socket.write(1);
    assert_eq!(socket.link.sets.borrow().len(), 3);
    socket.link.sets_work.set(true);
    advance(1_000 * MS).await;
    socket.write(1);
    assert_eq!(socket.control.state, State::Cubic(Handover::Loss));
    assert_eq!(
        socket.counts(),
        [("reno", 1), ("loss", 1), ("sets_failed", 2)]
    );
}
