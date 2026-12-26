//! Calls that wait briefly for one of the relay's own places (M6-C942).
//!
//! A relay runs `max_pending_operations` calls at once. When Redis is silent
//! for a moment, all of them wait for it, and at a thousand calls a second
//! the places are gone after an eighth of a second. Without this line every
//! further call is refused until Redis answers.
//!
//! A waiting call has asked nothing and nobody: it holds its head, reads no
//! body and costs Redis nothing until it has a place. The line has a fixed
//! length and a call leaves after [`WAIT`].
//!
//! One caller alone may fill the line. It costs the others nothing: places go
//! round the callers that wait, one each in turn, and in a full line a call of
//! a caller with fewer waiting calls takes the place of the newest call of the
//! caller with the most.
//!
//! Calls that already waited for a full exit take the same places. While both
//! kinds wait, every other place goes to one of them.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::Instant,
};

/// Longer than a disk or a failover holds Redis up in most cases, and short
/// beside what a caller waits for an answer.
pub(super) const WAIT: Duration = Duration::from_secs(2);

/// Who waits: a caller whose signature was checked.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) enum Caller {
    /// Not known yet. All of these are one caller.
    Unknown,
    #[allow(dead_code)] // Until the signature is checked before the reads.
    Known([u8; 16]),
}

type Grant = oneshot::Sender<OwnedSemaphorePermit>;

struct Waiting {
    /// `None` for a call that waited for a full exit before.
    caller: Option<Caller>,
    grant: Grant,
}

/// What the callers and the task that hands out places share.
#[derive(Default)]
struct Counts {
    /// Calls in the line now.
    waiting: AtomicUsize,
    /// Calls that left since the task last cleared them away.
    left: AtomicUsize,
}

/// One call's stay in the line.
struct Stay<'a>(&'a Counts);

impl<'a> Stay<'a> {
    fn begin(counts: &'a Counts) -> Self {
        counts.waiting.fetch_add(1, Ordering::AcqRel);
        Self(counts)
    }
}

impl Drop for Stay<'_> {
    fn drop(&mut self) {
        self.0.left.fetch_add(1, Ordering::Release);
        self.0.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

pub(crate) struct CallLine {
    relay: Arc<Semaphore>,
    /// Zero: no line, a call without a place is refused at once.
    length: usize,
    counts: Arc<Counts>,
    joining: OnceLock<mpsc::Sender<Waiting>>,
}

impl CallLine {
    pub(super) fn new(relay: Arc<Semaphore>, length: usize) -> Self {
        Self {
            relay,
            length,
            counts: Arc::default(),
            joining: OnceLock::new(),
        }
    }

    /// One of the relay's places, now or within [`WAIT`].
    pub(crate) async fn place(&self, caller: Caller) -> Option<OwnedSemaphorePermit> {
        // No call goes past one that waits.
        if self.counts.waiting.load(Ordering::Acquire) == 0
            && let Ok(place) = Arc::clone(&self.relay).try_acquire_owned()
        {
            return Some(place);
        }
        if self.length == 0 {
            return None;
        }
        let _stay = Stay::begin(&self.counts);
        let (grant, granted) = oneshot::channel();
        let caller = Some(caller);
        self.joining().try_send(Waiting { caller, grant }).ok()?;
        // A place that arrives as the caller leaves goes back with `granted`.
        tokio::time::timeout(WAIT, granted).await.ok()?.ok()
    }

    /// One of the relay's places for a call that waited for a full exit and
    /// has its slot there.  [`super::ScopedAdmission::resume`] bounds them.
    pub(super) async fn place_again(&self, deadline: Instant) -> Option<OwnedSemaphorePermit> {
        if self.length == 0 {
            let place = Arc::clone(&self.relay).acquire_owned();
            return tokio::time::timeout_at(deadline, place).await.ok()?.ok();
        }
        if self.counts.waiting.load(Ordering::Acquire) == 0
            && let Ok(place) = Arc::clone(&self.relay).try_acquire_owned()
        {
            return Some(place);
        }
        let _stay = Stay::begin(&self.counts);
        let (grant, granted) = oneshot::channel();
        let caller = None;
        let place = async {
            self.joining().send(Waiting { caller, grant }).await.ok()?;
            granted.await.ok()
        };
        tokio::time::timeout_at(deadline, place).await.ok()?
    }

    /// Started by the first call that waits, on its runtime.
    fn joining(&self) -> &mpsc::Sender<Waiting> {
        self.joining.get_or_init(|| {
            let (joining, joined) = mpsc::channel(self.length);
            tokio::spawn(hand_out(
                Arc::clone(&self.relay),
                Line::new(self.length, Arc::clone(&self.counts)),
                joined,
            ));
            joining
        })
    }

    #[cfg(test)]
    fn waiting(&self) -> usize {
        self.counts.waiting.load(Ordering::Acquire)
    }
}

/// The only owner of the line. It asks for a place only while a call waits.
async fn hand_out(relay: Arc<Semaphore>, mut line: Line, mut joined: mpsc::Receiver<Waiting>) {
    loop {
        if line.is_empty() {
            let Some(waiting) = joined.recv().await else {
                return;
            };
            line.join(waiting);
            continue;
        }
        // Kept over the joins below, so that it stays first at the semaphore.
        let mut place = std::pin::pin!(Arc::clone(&relay).acquire_owned());
        loop {
            tokio::select! {
                waiting = joined.recv() => match waiting {
                    Some(waiting) => line.join(waiting),
                    None => return,
                },
                place = &mut place => {
                    let Ok(place) = place else { return };
                    line.hand(place);
                    break;
                }
            }
        }
    }
}

struct Line {
    length: usize,
    counts: Arc<Counts>,
    held: usize,
    /// Whose turn it is. Each caller with a waiting call is here once.
    turns: VecDeque<Caller>,
    calls: HashMap<Caller, VecDeque<Grant>>,
    /// Calls that waited for a full exit before.  `held` leaves them out.
    again: VecDeque<Grant>,
    /// Whether the next place is for one of those.
    again_next: bool,
}

impl Line {
    fn new(length: usize, counts: Arc<Counts>) -> Self {
        Self {
            length,
            counts,
            held: 0,
            turns: VecDeque::new(),
            calls: HashMap::new(),
            again: VecDeque::new(),
            again_next: true,
        }
    }

    fn is_empty(&self) -> bool {
        self.held == 0 && self.again.is_empty()
    }

    /// Without room the grant is dropped, and that is the caller's answer.
    fn join(&mut self, Waiting { caller, grant }: Waiting) {
        let Some(caller) = caller else {
            self.again.push_back(grant);
            return;
        };
        if self.held >= self.length {
            if self.counts.left.swap(0, Ordering::AcqRel) > 0 {
                self.clear_left();
            }
            if self.held >= self.length && !self.make_room(caller) {
                return;
            }
        }
        self.held += 1;
        if let Some(calls) = self.calls.get_mut(&caller) {
            calls.push_back(grant);
        } else {
            self.turns.push_back(caller);
            self.calls.insert(caller, VecDeque::from([grant]));
        }
    }

    /// Turns away the newest call of whoever has the most, unless `caller`
    /// would have as many then.
    fn make_room(&mut self, caller: Caller) -> bool {
        let own = self.calls.get(&caller).map_or(0, VecDeque::len);
        let Some(most) = self.calls.values_mut().max_by_key(|calls| calls.len()) else {
            return false;
        };
        if most.len() <= own + 1 {
            return false;
        }
        // It keeps at least one, so its turn stays.
        most.pop_back();
        self.held -= 1;
        true
    }

    fn clear_left(&mut self) {
        self.calls.retain(|_, calls| {
            calls.retain(|grant| !grant.is_closed());
            !calls.is_empty()
        });
        self.turns.retain(|caller| self.calls.contains_key(caller));
        self.again.retain(|grant| !grant.is_closed());
        self.held = self.calls.values().map(VecDeque::len).sum();
    }

    /// To the next call in turn, and past those whose caller has left.
    fn hand(&mut self, mut place: OwnedSemaphorePermit) {
        let again_first = self.again_next;
        for again in [again_first, !again_first] {
            let handed = if again {
                self.hand_again(place)
            } else {
                self.hand_in_turn(place)
            };
            match handed {
                Ok(()) => {
                    self.again_next = !again;
                    return;
                }
                Err(back) => place = back,
            }
        }
    }

    fn hand_again(&mut self, mut place: OwnedSemaphorePermit) -> Result<(), OwnedSemaphorePermit> {
        while let Some(grant) = self.again.pop_front() {
            match grant.send(place) {
                Ok(()) => return Ok(()),
                Err(back) => place = back,
            }
        }
        Err(place)
    }

    fn hand_in_turn(
        &mut self,
        mut place: OwnedSemaphorePermit,
    ) -> Result<(), OwnedSemaphorePermit> {
        while let Some(caller) = self.turns.pop_front() {
            let Some(calls) = self.calls.get_mut(&caller) else {
                continue;
            };
            let mut handed = Err(place);
            while let Err(place) = handed {
                let Some(grant) = calls.pop_front() else {
                    handed = Err(place);
                    break;
                };
                self.held -= 1;
                handed = grant.send(place);
            }
            if calls.is_empty() {
                self.calls.remove(&caller);
            } else {
                self.turns.push_back(caller);
            }
            match handed {
                Ok(()) => return Ok(()),
                Err(back) => place = back,
            }
        }
        Err(place)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::task::JoinSet;

    fn caller(name: &str) -> Caller {
        let mut key = [0; 16];
        key[..name.len()].copy_from_slice(name.as_bytes());
        Caller::Known(key)
    }

    /// A relay with `places`, all taken, and a line of `length`.
    fn full(places: usize, length: usize) -> (Arc<CallLine>, Vec<OwnedSemaphorePermit>) {
        let relay = Arc::new(Semaphore::new(places));
        let taken = (0..places)
            .map(|_| Arc::clone(&relay).try_acquire_owned().unwrap())
            .collect();
        (Arc::new(CallLine::new(relay, length)), taken)
    }

    /// Lets every other task run until it waits.
    async fn settle() {
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
    }

    /// `count` calls of one caller, each with its name and number as answer.
    async fn wait(
        line: &Arc<CallLine>,
        calls: &mut JoinSet<(String, usize, Option<OwnedSemaphorePermit>)>,
        name: &str,
        count: usize,
    ) {
        for number in 0..count {
            let (line, name) = (Arc::clone(line), name.to_owned());
            calls.spawn(async move {
                let place = line.place(caller(&name)).await;
                (name, number, place)
            });
            settle().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_line_a_full_relay_refuses_at_once() {
        let (line, mut taken) = full(2, 0);
        let began = Instant::now();
        assert!(line.place(Caller::Unknown).await.is_none());
        assert_eq!(began.elapsed(), Duration::ZERO);
        taken.pop();
        assert!(line.place(Caller::Unknown).await.is_some());
    }

    /// A stall as Redis has them: nobody is refused, and nothing stays behind.
    #[tokio::test(start_paused = true)]
    async fn a_burst_waits_for_the_places_that_come_back() {
        let (line, taken) = full(4, 100);
        let mut calls = JoinSet::new();
        wait(&line, &mut calls, "ann", 100).await;
        assert_eq!(line.waiting(), 100);
        tokio::time::sleep(Duration::from_millis(1_200)).await;
        drop(taken);
        while let Some(call) = calls.join_next().await {
            assert!(call.unwrap().2.is_some());
        }
        settle().await;
        assert_eq!(line.waiting(), 0);
        assert_eq!(line.relay.available_permits(), 4);
    }

    #[tokio::test(start_paused = true)]
    async fn a_call_waits_no_longer_than_it_may() {
        let (line, taken) = full(1, 4);
        let began = Instant::now();
        assert!(line.place(Caller::Unknown).await.is_none());
        assert_eq!(began.elapsed(), WAIT);
        // The place that comes back now is nobody's.
        drop(taken);
        settle().await;
        assert_eq!(line.relay.available_permits(), 1);
        assert!(line.place(Caller::Unknown).await.is_some());
    }

    /// A single call goes ahead of a caller's long row, and no new call goes
    /// ahead of one that waits.
    #[tokio::test(start_paused = true)]
    async fn places_go_round_the_callers() {
        let (line, mut taken) = full(1, 100);
        let mut calls = JoinSet::new();
        wait(&line, &mut calls, "ann", 50).await;
        wait(&line, &mut calls, "bob", 2).await;
        let mut order = Vec::new();
        for _ in 0..5 {
            taken.clear();
            let (name, number, place) = calls.join_next().await.unwrap().unwrap();
            order.push(format!("{name}{number}"));
            taken.push(place.unwrap());
        }
        assert_eq!(order, ["ann0", "bob0", "ann1", "bob1", "ann2"]);
    }

    /// Calls that waited for a full exit get every other place, whichever
    /// came first.
    #[tokio::test(start_paused = true)]
    async fn calls_that_waited_before_share_the_places() {
        let (line, mut taken) = full(1, 100);
        let mut calls = JoinSet::new();
        wait(&line, &mut calls, "ann", 3).await;
        let deadline = Instant::now() + WAIT;
        for number in 0..3 {
            let line = Arc::clone(&line);
            calls.spawn(async move {
                let place = line.place_again(deadline).await;
                ("again".to_owned(), number, place)
            });
            settle().await;
        }
        let mut order = Vec::new();
        while !calls.is_empty() {
            taken.clear();
            let (name, number, place) = calls.join_next().await.unwrap().unwrap();
            order.push(format!("{name}{number}"));
            taken.push(place.unwrap());
        }
        assert_eq!(
            order,
            ["again0", "ann0", "again1", "ann1", "again2", "ann2"]
        );
        // Without a line they wait as before.
        let (line, taken) = full(1, 0);
        assert!(line.place_again(Instant::now() + WAIT).await.is_none());
        drop(taken);
        assert!(line.place_again(Instant::now() + WAIT).await.is_some());
    }

    /// One caller may fill the line, and still can't keep another out of it.
    #[tokio::test(start_paused = true)]
    async fn a_full_line_makes_room_for_whoever_has_less() {
        let (line, taken) = full(1, 8);
        let mut calls = JoinSet::new();
        wait(&line, &mut calls, "ann", 8).await;
        // One more of the same is refused, at once.
        wait(&line, &mut calls, "ann", 1).await;
        assert!(calls.join_next().await.unwrap().unwrap().2.is_none());
        // Six of another take the four newest places and no more than half.
        wait(&line, &mut calls, "bob", 6).await;
        let mut refused = HashMap::<String, Vec<usize>>::new();
        for _ in 0..6 {
            let (name, number, place) = calls.join_next().await.unwrap().unwrap();
            assert!(place.is_none());
            refused.entry(name).or_default().push(number);
        }
        assert_eq!(refused["ann"], [7, 6, 5, 4]);
        assert_eq!(refused["bob"], [4, 5]);
        assert_eq!(line.waiting(), 8);
        drop(taken);
        while let Some(call) = calls.join_next().await {
            assert!(call.unwrap().2.is_some());
        }
    }

    /// A caller that leaves gives up its spot, and its place goes on.
    #[tokio::test(start_paused = true)]
    async fn a_call_whose_caller_left_holds_nothing() {
        let (line, taken) = full(1, 4);
        let mut gone = JoinSet::new();
        wait(&line, &mut gone, "ann", 4).await;
        gone.shutdown().await;
        assert_eq!(line.waiting(), 0);
        let mut calls = JoinSet::new();
        wait(&line, &mut calls, "bob", 4).await;
        assert_eq!(line.waiting(), 4);
        drop(taken);
        while let Some(call) = calls.join_next().await {
            assert!(call.unwrap().2.is_some());
        }
        settle().await;
        assert_eq!(line.relay.available_permits(), 1);
    }
}
