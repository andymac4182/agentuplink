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
    hash::Hash,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};

use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot},
    time::Instant,
};
use tunnel_catalog::CallerKey;

/// Longer than a disk or a failover holds Redis up in most cases, and short
/// beside what a caller waits for an answer.
pub(super) const WAIT: Duration = Duration::from_secs(2);

/// The line clears away calls that left once they are this part of it.
const CLEAR_PART: usize = 8;

type Grant = oneshot::Sender<OwnedSemaphorePermit>;

struct Waiting<K> {
    /// `None` for a call that waited for a full exit before.
    caller: Option<K>,
    grant: Grant,
}

/// How a call that found the relay full went on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LineOutcome {
    Admitted,
    TimedOut,
    /// The line was full of calls that go first, or there is none.
    LineFull,
    CallerLeft,
}

impl LineOutcome {
    pub(crate) const ALL: [Self; 4] = [
        Self::Admitted,
        Self::TimedOut,
        Self::LineFull,
        Self::CallerLeft,
    ];

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Admitted => "admitted",
            Self::TimedOut => "timed_out",
            Self::LineFull => "line_full",
            Self::CallerLeft => "caller_left",
        }
    }
}

/// One relay's calls that found it full, for its metrics.
#[derive(Debug, Default)]
pub(crate) struct LineCounters {
    current: AtomicU64,
    outcomes: [AtomicU64; LineOutcome::ALL.len()],
}

/// A reading of [`LineCounters`].
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct LineTotals {
    pub(crate) current: u64,
    /// In the order of [`LineOutcome::ALL`].
    pub(crate) outcomes: [u64; LineOutcome::ALL.len()],
}

impl LineCounters {
    pub(crate) fn totals(&self) -> LineTotals {
        LineTotals {
            current: self.current.load(Ordering::Relaxed),
            outcomes: self
                .outcomes
                .each_ref()
                .map(|it| it.load(Ordering::Relaxed)),
        }
    }
}

/// One call that found the relay full, counted when it ends.
struct Counted<'a> {
    counters: &'a LineCounters,
    outcome: LineOutcome,
}

impl<'a> Counted<'a> {
    fn begin(counters: &'a LineCounters) -> Self {
        counters.current.fetch_add(1, Ordering::Relaxed);
        Self {
            counters,
            outcome: LineOutcome::CallerLeft,
        }
    }
}

impl Drop for Counted<'_> {
    fn drop(&mut self) {
        self.counters.current.fetch_sub(1, Ordering::Relaxed);
        self.counters.outcomes[self.outcome as usize].fetch_add(1, Ordering::Relaxed);
    }
}

/// What the callers and the task that hands out places share.
#[derive(Default)]
struct Counts {
    /// Calls in the line now.
    waiting: AtomicUsize,
    /// Calls that left without an answer since the task last cleared them away.
    left: AtomicUsize,
}

/// One call's stay in the line.
struct Stay<'a> {
    counts: &'a Counts,
    answered: bool,
}

impl<'a> Stay<'a> {
    fn begin(counts: &'a Counts) -> Self {
        counts.waiting.fetch_add(1, Ordering::AcqRel);
        Self {
            counts,
            answered: false,
        }
    }
}

impl Drop for Stay<'_> {
    fn drop(&mut self) {
        if !self.answered {
            self.counts.left.fetch_add(1, Ordering::Release);
        }
        self.counts.waiting.fetch_sub(1, Ordering::AcqRel);
    }
}

/// `K` is who calls: whoever signed in, known before anything is asked of Redis.
pub(crate) struct CallLine<K = CallerKey> {
    relay: Arc<Semaphore>,
    /// Zero: no line, a call without a place is refused at once.
    length: usize,
    counts: Arc<Counts>,
    joining: OnceLock<mpsc::Sender<Waiting<K>>>,
}

impl<K: Copy + Eq + Hash + Send + 'static> CallLine<K> {
    pub(super) fn new(relay: Arc<Semaphore>, length: usize) -> Self {
        Self {
            relay,
            length,
            counts: Arc::default(),
            joining: OnceLock::new(),
        }
    }

    /// One of the relay's places if one is free. No call goes past one that
    /// waits.
    pub(crate) fn place_now(&self) -> Option<OwnedSemaphorePermit> {
        if self.counts.waiting.load(Ordering::Acquire) > 0 {
            return None;
        }
        Arc::clone(&self.relay).try_acquire_owned().ok()
    }

    /// One of the relay's places within [`WAIT`], for a call that
    /// [`CallLine::place_now`] had none for.
    pub(crate) async fn place_later(
        &self,
        caller: K,
        counters: &LineCounters,
    ) -> Option<OwnedSemaphorePermit> {
        let mut counted = Counted::begin(counters);
        let place = self.wait(caller).await;
        counted.outcome = match &place {
            Ok(_) => LineOutcome::Admitted,
            Err(refused) => *refused,
        };
        place.ok()
    }

    async fn wait(&self, caller: K) -> Result<OwnedSemaphorePermit, LineOutcome> {
        if self.length == 0 {
            return Err(LineOutcome::LineFull);
        }
        let mut stay = Stay::begin(&self.counts);
        let (grant, granted) = oneshot::channel();
        let caller = Some(caller);
        let joined = self.joining().try_send(Waiting { caller, grant });
        if joined.is_err() {
            stay.answered = true;
            return Err(LineOutcome::LineFull);
        }
        // A place that arrives as the caller leaves goes back with `granted`.
        let Ok(place) = tokio::time::timeout(WAIT, granted).await else {
            return Err(LineOutcome::TimedOut);
        };
        stay.answered = true;
        place.map_err(|_| LineOutcome::LineFull)
    }

    /// One of the relay's places for a call that waited for a full exit and
    /// has its slot there.  [`super::ScopedAdmission::resume`] bounds them.
    pub(super) async fn place_again(&self, deadline: Instant) -> Option<OwnedSemaphorePermit> {
        if self.length == 0 {
            let place = Arc::clone(&self.relay).acquire_owned();
            return tokio::time::timeout_at(deadline, place).await.ok()?.ok();
        }
        if let Some(place) = self.place_now() {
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
    fn joining(&self) -> &mpsc::Sender<Waiting<K>> {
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
    async fn place(&self, caller: K, counters: &LineCounters) -> Option<OwnedSemaphorePermit> {
        match self.place_now() {
            Some(place) => Some(place),
            None => self.place_later(caller, counters).await,
        }
    }

    #[cfg(test)]
    fn waiting(&self) -> usize {
        self.counts.waiting.load(Ordering::Acquire)
    }
}

/// The only owner of the line. It asks for a place only while a call waits.
async fn hand_out<K: Copy + Eq + Hash>(
    relay: Arc<Semaphore>,
    mut line: Line<K>,
    mut joined: mpsc::Receiver<Waiting<K>>,
) {
    loop {
        if line.is_empty() {
            line.release();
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

struct Line<K> {
    length: usize,
    counts: Arc<Counts>,
    held: usize,
    /// Whose turn it is. Each caller with a waiting call is here once.
    turns: VecDeque<K>,
    calls: HashMap<K, Calls>,
    /// The callers with one waiting call, with two, and so on. The last is
    /// never empty, so whoever has the most is found without a search.
    levels: Vec<Vec<K>>,
    /// Calls that waited for a full exit before.  `held` leaves them out.
    again: VecDeque<Grant>,
    /// Whether the next place is for one of those.
    again_next: bool,
}

/// One caller's waiting calls, oldest first.
struct Calls {
    grants: VecDeque<Grant>,
    /// Where the caller is in its level.
    at: usize,
}

impl<K: Copy + Eq + Hash> Line<K> {
    fn new(length: usize, counts: Arc<Counts>) -> Self {
        Self {
            length,
            counts,
            held: 0,
            turns: VecDeque::new(),
            calls: HashMap::new(),
            levels: Vec::new(),
            again: VecDeque::new(),
            again_next: true,
        }
    }

    fn is_empty(&self) -> bool {
        self.held == 0 && self.again.is_empty()
    }

    /// Gives back all memory. For an empty line, so that a relay on which
    /// nobody waits pays nothing for it.
    fn release(&mut self) {
        *self = Self::new(self.length, Arc::clone(&self.counts));
    }

    /// Without room the grant is dropped, and that is the caller's answer.
    fn join(&mut self, Waiting { caller, grant }: Waiting<K>) {
        let Some(caller) = caller else {
            self.again.push_back(grant);
            return;
        };
        if self.held >= self.length {
            // The walk is paid for by the calls that it clears away.
            let left = self.counts.left.load(Ordering::Acquire);
            if left.saturating_mul(CLEAR_PART) >= self.length {
                self.counts.left.fetch_sub(left, Ordering::AcqRel);
                self.clear_left();
            }
            if self.held >= self.length && !self.make_room(caller) {
                return;
            }
        }
        self.add(caller, grant);
    }

    fn add(&mut self, caller: K, grant: Grant) {
        self.held += 1;
        if let Some(calls) = self.calls.get_mut(&caller) {
            calls.grants.push_back(grant);
            let now = calls.grants.len();
            self.change_level(caller, now - 1, now);
        } else {
            let calls = Calls {
                grants: VecDeque::from([grant]),
                at: 0,
            };
            self.calls.insert(caller, calls);
            self.turns.push_back(caller);
            self.change_level(caller, 0, 1);
        }
    }

    /// `caller` had `before` waiting calls and has `now`.
    fn change_level(&mut self, caller: K, before: usize, now: usize) {
        if before > 0
            && let Some(at) = self.calls.get(&caller).map(|calls| calls.at)
        {
            let level = &mut self.levels[before - 1];
            level.swap_remove(at);
            let moved = level.get(at).copied();
            if let Some(moved) = moved.and_then(|moved| self.calls.get_mut(&moved)) {
                moved.at = at;
            }
        }
        if now > 0 {
            if self.levels.len() < now {
                self.levels.resize_with(now, Vec::new);
            }
            let level = &mut self.levels[now - 1];
            if let Some(calls) = self.calls.get_mut(&caller) {
                calls.at = level.len();
            }
            level.push(caller);
        }
        while self.levels.last().is_some_and(Vec::is_empty) {
            self.levels.pop();
        }
    }

    /// Turns away the newest call of whoever has the most, unless `caller`
    /// would have as many then. Each time the two are closer than before, so
    /// callers can't push each other out in turns.
    fn make_room(&mut self, caller: K) -> bool {
        let own = self
            .calls
            .get(&caller)
            .map_or(0, |calls| calls.grants.len());
        let most = self.levels.len();
        if most <= own + 1 {
            return false;
        }
        let Some(&other) = self.levels[most - 1].last() else {
            return false;
        };
        // It keeps at least one, so its turn stays.
        if let Some(calls) = self.calls.get_mut(&other) {
            calls.grants.pop_back();
        }
        self.held -= 1;
        self.change_level(other, most, most - 1);
        true
    }

    fn clear_left(&mut self) {
        let turns = std::mem::take(&mut self.turns);
        let mut calls = std::mem::take(&mut self.calls);
        self.levels.clear();
        self.held = 0;
        for caller in turns {
            let grants = calls.remove(&caller).map(|calls| calls.grants);
            for grant in grants.into_iter().flatten() {
                if !grant.is_closed() {
                    self.add(caller, grant);
                }
            }
        }
        self.again.retain(|grant| !grant.is_closed());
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
            let before = calls.grants.len();
            let mut handed = Err(place);
            while let Err(place) = handed {
                let Some(grant) = calls.grants.pop_front() else {
                    handed = Err(place);
                    break;
                };
                handed = grant.send(place);
            }
            let now = calls.grants.len();
            self.held -= before - now;
            self.change_level(caller, before, now);
            if now == 0 {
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

    /// A relay with `places`, all taken, and a line of `length`.
    fn full(
        places: usize,
        length: usize,
    ) -> (Arc<CallLine<&'static str>>, Vec<OwnedSemaphorePermit>) {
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
        line: &Arc<CallLine<&'static str>>,
        calls: &mut JoinSet<(String, usize, Option<OwnedSemaphorePermit>)>,
        name: &'static str,
        count: usize,
    ) {
        for number in 0..count {
            let line = Arc::clone(line);
            calls.spawn(async move {
                let place = line.place(name, &LineCounters::default()).await;
                (name.to_owned(), number, place)
            });
            settle().await;
        }
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_line_a_full_relay_refuses_at_once() {
        let (line, mut taken) = full(2, 0);
        let began = Instant::now();
        assert!(line.place("ann", &LineCounters::default()).await.is_none());
        assert_eq!(began.elapsed(), Duration::ZERO);
        taken.pop();
        assert!(line.place("ann", &LineCounters::default()).await.is_some());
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
        assert!(line.place("ann", &LineCounters::default()).await.is_none());
        assert_eq!(began.elapsed(), WAIT);
        // The place that comes back now is nobody's.
        drop(taken);
        settle().await;
        assert_eq!(line.relay.available_permits(), 1);
        assert!(line.place("ann", &LineCounters::default()).await.is_some());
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

    /// Refused callers that try again at once come to an end, with as many
    /// calls each, and nobody goes round in circles.
    #[tokio::test]
    async fn callers_do_not_push_each_other_out_in_turns() {
        const LENGTH: usize = 64;
        let names = ["ann", "bob", "cat"];
        let mut line = Line::new(LENGTH, Arc::default());
        let mut waiting: Vec<(usize, oneshot::Receiver<_>)> = Vec::new();
        let mut gave_way = 0;
        // Ann comes first and fills the line. Then all three ask for ever more.
        for step in 0..10_000 {
            let who = if step < LENGTH { 0 } else { step % names.len() };
            let (grant, granted) = oneshot::channel();
            line.join(Waiting {
                caller: Some(names[who]),
                grant,
            });
            waiting.push((who, granted));
            let before = waiting.len();
            let newest = waiting.len() - 1;
            let refused = matches!(
                waiting[newest].1.try_recv(),
                Err(oneshot::error::TryRecvError::Closed)
            );
            waiting.retain_mut(|(_, granted)| {
                matches!(granted.try_recv(), Err(oneshot::error::TryRecvError::Empty))
            });
            assert!(before - waiting.len() <= 1, "one goes for one that comes");
            gave_way += usize::from(waiting.len() < before && !refused);
            assert_eq!(line.held, waiting.len());
            assert_eq!(line.held, (step + 1).min(LENGTH));
        }
        let mut each = [0; 3];
        for (who, _) in &waiting {
            each[*who] += 1;
        }
        each.sort_unstable();
        assert_eq!(each, [21, 21, 22]);
        assert_eq!(line.levels.len(), 22);
        // Ann's calls gave way until the three had the same, and then none
        // did, although all three went on asking.
        let ann = waiting.iter().filter(|(who, _)| *who == 0).count();
        assert_eq!(gave_way, LENGTH - ann);
        // And all of it is given back.
        let relay = Arc::new(Semaphore::new(1));
        while !line.is_empty() {
            line.hand(Arc::clone(&relay).try_acquire_owned().unwrap());
            waiting.retain_mut(|(_, granted)| granted.try_recv().is_err());
        }
        assert!(waiting.is_empty() && line.levels.is_empty() && line.calls.is_empty());
    }

    /// What a walk over all callers would show: a newcomer costs the same
    /// however many wait.
    #[tokio::test]
    async fn the_levels_agree_with_the_calls() {
        const LENGTH: usize = 100;
        let mut line = Line::<usize>::new(LENGTH, Arc::default());
        let mut waiting = Vec::new();
        let relay = Arc::new(Semaphore::new(1));
        for step in 0..5_000_usize {
            let caller = (step * step + step / 7) % 23;
            let (grant, granted) = oneshot::channel();
            line.join(Waiting {
                caller: Some(caller),
                grant,
            });
            waiting.push(granted);
            if step % 3 == 0 {
                // Some leave, and some get a place.
                let at = (step * 31) % waiting.len();
                drop(waiting.swap_remove(at));
                line.counts.left.fetch_add(1, Ordering::Release);
                line.hand(Arc::clone(&relay).try_acquire_owned().unwrap());
            }
            waiting.retain_mut(|granted| {
                matches!(granted.try_recv(), Err(oneshot::error::TryRecvError::Empty))
            });
            assert_eq!(line.turns.len(), line.calls.len());
            assert!(line.held <= LENGTH);
            assert_eq!(
                line.held,
                line.calls
                    .values()
                    .map(|calls| calls.grants.len())
                    .sum::<usize>()
            );
            for (caller, calls) in &line.calls {
                assert_eq!(line.levels[calls.grants.len() - 1][calls.at], *caller);
            }
            assert_eq!(
                line.levels.iter().map(Vec::len).sum::<usize>(),
                line.calls.len()
            );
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

    #[tokio::test(start_paused = true)]
    async fn each_wait_is_counted_by_how_it_ended() {
        let counters = LineCounters::default();
        let (line, taken) = full(1, 1);
        {
            let mut left = std::pin::pin!(line.place("ann", &counters));
            assert!(futures_util::poll!(&mut left).is_pending());
            assert_eq!(counters.totals().current, 1);
            settle().await;
        }
        assert!(line.place("ann", &counters).await.is_none());
        let (none, _taken) = full(1, 0);
        assert!(none.place("ann", &counters).await.is_none());
        let (place, ()) = tokio::join!(line.place("ann", &counters), async {
            settle().await;
            drop(taken);
        });
        assert!(place.is_some());
        drop(place);
        // A call that finds a place at once is not one of these.
        assert!(line.place("ann", &counters).await.is_some());
        let totals = counters.totals();
        assert_eq!((totals.current, totals.outcomes), (0, [1, 1, 1, 1]));
    }
}
