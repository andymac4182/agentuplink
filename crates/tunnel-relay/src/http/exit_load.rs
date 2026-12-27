//! How busy the exits of a group are, as far as this relay knows, and which
//! of them a call should try first (`exit_groups = "local-first"`).
//!
//! An exit's *unanswered* calls, those without a first byte yet, are its
//! queue: a slow exit or a slow service builds one whatever its speed.  An
//! open WebSocket or a long download has been answered and only takes a place.
//!
//! For an exit of this relay the counts hold the calls of every relay.  For
//! one elsewhere they hold this relay's own, beside what the owner said last
//! ([`Told`]), which an older owner never says.  Nothing here grants anything
//! or is asked of anyone: a wrong count costs a detour, not a permission.

use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use tokio::time::Instant;
use uuid::Uuid;

use super::OwnerScope;

/// Fewer unanswered calls than this are no reason to leave this relay, unless
/// they fill half of what its exit may run or calls have been seen to wait.
const DEEP: u32 = 3;
/// How long news of an exit elsewhere counts, and the least silence with
/// calls unanswered that makes an exit look dead. An owner's lease is always
/// longer, and an exit whose lease has ended is no member of the choice.
const NEWS: Duration = Duration::from_secs(1);
/// After this long without a call, what is known of an exit's speed is old.
const MEMORY: Duration = Duration::from_secs(10);
/// An exit without calls is forgotten after this long.
const FORGET: Duration = Duration::from_secs(60);
/// Shares are counted in parts of this.
const WHOLE: u32 = 1_024;
/// Calls that an exit runs side by side are counted in parts of this.
const PART: u32 = 16;
/// So many side by side, in the same parts, promise half as many again.
const WIDE: u32 = 8 * PART;
/// One call in this many stays although no more have been seen to fit. Else
/// an exit whose calls all leave in time would never show that more do.
const TRY_ONE_MORE: usize = 128;
/// The same while the last one that did found no queue.
const TRY_MORE: usize = 8;
/// Never fewer entries than this before a walk over all of them.
const SWEEP: usize = 256;

/// What an owner says of its exit on an answer to another relay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Told {
    pub(crate) unanswered: u32,
    pub(crate) open: u32,
}

impl Told {
    /// Two plain numbers, or nothing.
    pub(crate) fn read(value: &str) -> Option<Self> {
        let number = |text: &str| {
            let plain = !text.is_empty() && text.bytes().all(|it| it.is_ascii_digit());
            plain.then(|| text.parse().ok()).flatten()
        };
        let (unanswered, open) = value.split_once(',')?;
        Some(Self {
            unanswered: number(unanswered)?,
            open: number(open)?,
        })
    }
}

impl std::fmt::Display for Told {
    fn fmt(&self, to: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(to, "{},{}", self.unanswered, self.open)
    }
}

/// One service at one exit. A service that is slow or fails says nothing of
/// the exit's others.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Behind {
    pub(crate) exit: OwnerScope,
    pub(crate) service: Uuid,
}

/// One service's calls at one exit and how they went lately.
pub(crate) struct ExitLoad {
    base: Instant,
    /// The owner epoch that all but the two counts below is about. An exit
    /// that connected again may be another process on another relay.
    epoch: AtomicU64,
    /// What runs at the exit, for any service.
    open: Arc<AtomicU32>,
    /// This service's calls without a first byte.
    unanswered: AtomicU32,
    /// When an answer came last, or the first call since there were none
    /// unanswered: the exit has been silent since then, if any wait now.
    silent_from: AtomicU64,
    /// Microseconds to the first byte lately, and 0 before the first one.
    first_byte: AtomicU32,
    /// The quickest of them lately, which is what a call takes that waits for
    /// no other.
    quickest: AtomicU32,
    /// What a call takes that began beside no other, or that was as quick.
    alone: AtomicU32,
    /// By how much lone calls differ from `alone`, on average.
    uneven: AtomicU32,
    /// How many calls the exit runs side by side before they wait for each
    /// other, as far as their times have shown, in parts of a call. 0 before
    /// calls that began beside another have shown anything.
    fits: AtomicU32,
    /// The parts of the last call at more than `fits` if it waited for no
    /// other, and 0 once as many have.
    fitted: AtomicU32,
    /// One did not, and none has been seen to wait since.
    rising: AtomicBool,
    /// The share of calls that failed lately, of [`WHOLE`].
    failing: AtomicU32,
    /// The calls of others there, as the owner said, and when.
    others: AtomicU32,
    others_open: AtomicU32,
    told_at: AtomicU64,
    /// When the call began whose answer said so: an answer to an older call
    /// may arrive later, and is then older news.
    told_began: AtomicU64,
    used_at: AtomicU64,
    /// A call finds out whether an exit that seemed dead works again.
    trying: AtomicBool,
    tried_at: AtomicU64,
}

fn micros(of: Duration) -> u64 {
    u64::try_from(of.as_micros()).unwrap_or(u64::MAX)
}

/// What the choice compares.
#[derive(Clone, Copy, Debug)]
struct View {
    unanswered: u32,
    open: u32,
    /// Microseconds to the first byte, or the present silence if longer.
    /// `None` when nothing recent is known.
    first_byte: Option<u64>,
    quickest: u64,
    /// See [`ExitLoad::fits`].
    fits: u32,
    /// See [`ExitLoad::rising`].
    rising: bool,
    /// It runs as many calls as it may.
    full: bool,
    /// Connected to this relay.
    here: bool,
    standing: Standing,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Standing {
    Good,
    /// Nothing recent is known, and one call is finding out or may.
    Unknown {
        free: bool,
    },
    /// It fails most calls, or answers none. One call at a time, and one a
    /// second, may try it again.
    Bad {
        due: bool,
        /// A call tries it now.
        trying: bool,
    },
}

impl ExitLoad {
    fn new(base: Instant, open: Arc<AtomicU32>) -> Self {
        Self {
            base,
            open,
            epoch: AtomicU64::new(0),
            unanswered: AtomicU32::new(0),
            silent_from: AtomicU64::new(0),
            first_byte: AtomicU32::new(0),
            quickest: AtomicU32::new(0),
            alone: AtomicU32::new(0),
            uneven: AtomicU32::new(0),
            fits: AtomicU32::new(0),
            fitted: AtomicU32::new(0),
            rising: AtomicBool::new(false),
            failing: AtomicU32::new(0),
            others: AtomicU32::new(0),
            others_open: AtomicU32::new(0),
            told_at: AtomicU64::new(0),
            told_began: AtomicU64::new(0),
            used_at: AtomicU64::new(0),
            trying: AtomicBool::new(false),
            tried_at: AtomicU64::new(0),
        }
    }

    /// Never zero, which stands for "not yet".
    fn now(&self) -> u64 {
        micros(self.base.elapsed()).max(1)
    }

    fn begin(self: &Arc<Self>) -> Arc<CallWatch> {
        let now = self.now();
        if Self::since(&self.used_at, now).is_some_and(|age| age >= micros(MEMORY)) {
            self.forget();
        }
        self.open.fetch_add(1, Relaxed);
        let before = self.unanswered.fetch_add(1, Relaxed);
        if before == 0 {
            self.silent_from.store(now, Relaxed);
        }
        self.used_at.store(now, Relaxed);
        Arc::new(CallWatch {
            exit: Arc::clone(self),
            began: now,
            epoch: self.epoch.load(Relaxed),
            depth: before.saturating_add(1),
            answered: AtomicBool::new(false),
            tries: AtomicBool::new(false),
        })
    }

    /// Forget how calls went.
    fn forget(&self) {
        self.first_byte.store(0, Relaxed);
        self.quickest.store(0, Relaxed);
        self.alone.store(0, Relaxed);
        self.uneven.store(0, Relaxed);
        self.fits.store(0, Relaxed);
        self.fitted.store(0, Relaxed);
        self.rising.store(false, Relaxed);
        self.failing.store(0, Relaxed);
    }

    /// Learn from a call that began as the `depth`th how many fit side by
    /// side. One that took no longer than a lone one shows that so many do,
    /// unless it came just before another ended: it takes two in a row. One
    /// that did take longer may have waited, or be a long one, so that
    /// several are needed to bring the number down.
    fn learn(&self, depth: u32, took: u32) {
        let usual = self.alone.load(Relaxed);
        if usual == 0 {
            self.uneven.store(took / 8, Relaxed);
        } else if depth <= 1 {
            let uneven = self.uneven.load(Relaxed);
            let now = uneven - uneven / 10 + took.abs_diff(usual) / 10;
            self.uneven.store(now, Relaxed);
        }
        let _ = self.alone.try_update(Relaxed, Relaxed, |old| {
            // One beside others that is much quicker: the service is now.
            match old {
                0 => Some(took),
                old if depth <= 1 || took < old - old / 4 => Some(old - old / 10 + took / 10),
                _ => None,
            }
        });
        if depth <= 1 {
            return;
        }
        let usual = self.alone.load(Relaxed);
        let depth = depth.saturating_mul(PART);
        let less = depth - PART;
        let fits = self.fits.load(Relaxed);
        // Beyond what they differ by anyway, it has waited.
        let uneven = self.uneven.load(Relaxed).saturating_mul(2);
        let quick = took <= usual.saturating_add(uneven.clamp(usual / 16, usual / 4));
        if quick && depth <= fits {
            return;
        }
        self.rising.store(quick, Relaxed);
        let before = self.fitted.load(Relaxed);
        if quick && before == 0 {
            self.fitted.store(depth, Relaxed);
            return;
        }
        if quick || depth <= before {
            self.fitted.store(0, Relaxed);
        }
        let now = match (fits, quick) {
            // Where so many fit there is mostly no queue at all.
            (_, true) => depth + if depth >= WIDE { depth / 2 } else { 0 },
            (0, false) => less,
            (_, false) if fits > less => fits - (fits - less).div_ceil(4),
            _ => return,
        };
        self.fits.store(now, Relaxed);
    }

    /// How long without any answer makes the exit look dead: four times what
    /// an answer takes, so that a slow service doesn't.
    fn patience(&self) -> u64 {
        micros(NEWS).max(4 * u64::from(self.first_byte.load(Relaxed)))
    }

    fn since(at: &AtomicU64, now: u64) -> Option<u64> {
        let at = at.load(Relaxed);
        (at != 0).then(|| now.saturating_sub(at))
    }

    /// Forget what was known when the exit has a new owner.
    fn belongs_to(&self, epoch: u64) {
        if self.epoch.swap(epoch, Relaxed) != epoch {
            self.forget();
            self.told_at.store(0, Relaxed);
            self.told_began.store(0, Relaxed);
            self.silent_from.store(self.now(), Relaxed);
            self.trying.store(false, Relaxed);
            self.tried_at.store(0, Relaxed);
        }
    }

    fn note(&self, failed: bool) {
        let to = if failed { WHOLE } else { 0 };
        let _ = self
            .failing
            .try_update(Relaxed, Relaxed, |old| Some((old * 4 + to) / 5));
    }

    /// How long an exit that fails or is silent rests before the next try:
    /// about a second, and not the same at every relay.
    fn rest(&self) -> u64 {
        let half = micros(NEWS) / 2;
        micros(NEWS) - half / 2 + self.tried_at.load(Relaxed) % half
    }

    fn view(&self, here: bool, places: u32) -> View {
        let now = self.now();
        let own = self.unanswered.load(Relaxed);
        let within = |at, limit: u64| Self::since(at, now).is_some_and(|age| age < limit);
        let told = !here && within(&self.told_at, micros(NEWS));
        let of_others = |count: &AtomicU32| if told { count.load(Relaxed) } else { 0 };
        let open = self.open.load(Relaxed);
        let open = open.saturating_add(of_others(&self.others_open));
        let silence = if own == 0 {
            0
        } else {
            now.saturating_sub(self.silent_from.load(Relaxed))
        };
        let usual = u64::from(self.first_byte.load(Relaxed));
        let first_byte =
            (usual > 0 && within(&self.used_at, micros(MEMORY))).then(|| usual.max(silence));
        let recent = within(&self.used_at, micros(MEMORY));
        let bad = silence > self.patience() || (recent && self.failing.load(Relaxed) > WHOLE / 2);
        let standing = if bad {
            let rested = !within(&self.tried_at, self.rest());
            let trying = self.trying.load(Relaxed);
            Standing::Bad {
                due: rested && !trying,
                trying,
            }
        } else if here || told {
            Standing::Good
        } else {
            // Also every exit of an owner that says nothing.

            Standing::Unknown { free: own == 0 }
        };
        View {
            unanswered: own.saturating_add(of_others(&self.others)),
            open,
            first_byte,
            quickest: u64::from(self.quickest.load(Relaxed)),
            fits: self.fits.load(Relaxed),
            rising: self.rising.load(Relaxed),
            full: open >= places,
            here,
            standing,
        }
    }
}

/// One call to an exit, until every holder has dropped it.
pub(crate) struct CallWatch {
    exit: Arc<ExitLoad>,
    began: u64,
    epoch: u64,
    /// The unanswered calls when it began, with this one.
    depth: u32,
    answered: AtomicBool,
    tries: AtomicBool,
}

impl CallWatch {
    /// What the owner said of its exit when it took this call. That includes
    /// this relay's calls, and only the others' are kept: this relay knows
    /// its own better.
    pub(crate) fn hear(&self, told: Told) {
        let exit = &self.exit;
        if !self.is_news() || exit.told_began.fetch_max(self.began, Relaxed) > self.began {
            return;
        }
        let without = |all: u32, own: &AtomicU32| all.saturating_sub(own.load(Relaxed));
        let unanswered = without(told.unanswered, &exit.unanswered);
        exit.others.store(unanswered, Relaxed);
        let open = without(told.open, &exit.open);
        exit.others_open.store(open, Relaxed);
        exit.told_at.store(exit.now(), Relaxed);
    }

    /// What the owner said last, while it counts.
    #[cfg(test)]
    pub(super) fn heard(&self) -> Option<Told> {
        let exit = &self.exit;
        let age = ExitLoad::since(&exit.told_at, exit.now())?;
        (age < micros(NEWS)).then(|| Told {
            unanswered: exit.others.load(Relaxed),
            open: exit.others_open.load(Relaxed),
        })
    }

    /// A call of its own, at an exit that has no other.
    #[cfg(test)]
    pub(super) fn alone() -> Arc<Self> {
        Arc::new(ExitLoad::new(Instant::now(), Arc::default())).begin()
    }

    /// How this call counted, once it has.
    #[cfg(test)]
    pub(super) fn counted_as_failed(&self) -> Option<bool> {
        let answered = self.answered.load(Relaxed);
        answered.then(|| self.exit.failing.load(Relaxed) > 0)
    }

    /// Whether a time to the first byte is known of its exit.
    #[cfg(test)]
    pub(super) fn has_timed(&self) -> bool {
        self.exit.first_byte.load(Relaxed) > 0 || self.exit.quickest.load(Relaxed) > 0
    }

    /// What to say of an exit of this relay, this call included.
    pub(crate) fn tell(&self) -> Told {
        Told {
            unanswered: self.exit.unanswered.load(Relaxed),
            open: self.exit.open.load(Relaxed),
        }
    }

    /// The exit still has the owner that it had when this call began.
    fn is_news(&self) -> bool {
        self.exit.epoch.load(Relaxed) == self.epoch
    }

    /// The exit answered, and said only that it could not reach what the
    /// caller had named. It is there, and nothing else is learned: neither that
    /// its service works nor how quick it is.
    pub(crate) fn answered_of_target(&self) {
        if self.answered.swap(true, Relaxed) {
            return;
        }
        self.exit.unanswered.fetch_sub(1, Relaxed);
        if self.is_news() {
            self.exit.silent_from.store(self.exit.now(), Relaxed);
            self.done_trying();
        }
    }

    /// The first byte came, or a refusal in place of it. Only the first call
    /// of this counts.
    pub(crate) fn answered(&self, failed: bool) {
        if self.answered.swap(true, Relaxed) {
            return;
        }
        let now = self.exit.now();
        self.exit.unanswered.fetch_sub(1, Relaxed);
        if !self.is_news() {
            return;
        }
        self.exit.silent_from.store(now, Relaxed);
        self.exit.note(failed);
        if !failed {
            // What a refusal took says nothing about the service.
            let took = u32::try_from(now.saturating_sub(self.began))
                .unwrap_or(u32::MAX)
                .max(1);
            let _ = self.exit.first_byte.try_update(Relaxed, Relaxed, |old| {
                Some(match old {
                    0 => took,
                    // Up quickly and down slowly.
                    old if took > old => old + (took - old) / 4,
                    old => old - (old - took) / 10,
                })
            });
            let usual = self.exit.first_byte.load(Relaxed);
            let _ = self.exit.quickest.try_update(Relaxed, Relaxed, |old| {
                Some(match old {
                    0 => took,
                    // It rises slowly, so that a service may become slower.
                    old => took.min(old + usual.saturating_sub(old).div_ceil(100)),
                })
            });
            self.exit.learn(self.depth, took);
        }
        self.done_trying();
    }

    fn try_again(&self) {
        self.tries.store(true, Relaxed);
        self.exit.trying.store(true, Relaxed);
        self.exit.tried_at.store(self.exit.now(), Relaxed);
    }

    fn done_trying(&self) {
        if self.tries.swap(false, Relaxed) && self.is_news() {
            self.exit.trying.store(false, Relaxed);
        }
    }
}

impl Drop for CallWatch {
    fn drop(&mut self) {
        let now = self.exit.now();
        self.exit.open.fetch_sub(1, Relaxed);
        self.exit.used_at.store(now, Relaxed);
        if !*self.answered.get_mut() {
            self.exit.unanswered.fetch_sub(1, Relaxed);
            // The caller gave up. After a long wait the exit is to blame.
            if self.is_news() && now.saturating_sub(self.began) > self.exit.patience() {
                self.exit.note(true);
            }
        }
        self.done_trying();
    }
}

/// A session's place at an exit, for as long as it lives. How long it runs and
/// how it ends says nothing about any calls.
pub(crate) struct Place(Arc<AtomicU32>);

impl Drop for Place {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

/// One member that may take the call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Member {
    pub(super) device: Uuid,
    /// It is connected to this relay.
    pub(super) here: bool,
    /// Its owner's epoch.
    pub(super) epoch: u64,
}

/// Every exit that a group call could have used lately. The task that hands
/// out places owns this.
pub(super) struct Loads {
    base: Instant,
    exits: HashMap<Behind, Arc<ExitLoad>>,
    /// What runs at each of these exits.
    open: HashMap<OwnerScope, Arc<AtomicU32>>,
    sweep_at: usize,
    /// Calls that one exit may run.
    places: u32,
    dice: u64,
}

impl Loads {
    pub(super) fn new(places: usize) -> Self {
        Self {
            base: Instant::now(),
            exits: HashMap::new(),
            open: HashMap::new(),
            sweep_at: SWEEP,
            places: u32::try_from(places).unwrap_or(u32::MAX),
            dice: Uuid::new_v4().as_u64_pair().0 | 1,
        }
    }

    /// Count a call to an exit that groups use for this service.
    pub(super) fn begin(&self, call: Behind) -> Option<Arc<CallWatch>> {
        self.exits.get(&call).map(ExitLoad::begin)
    }

    /// Count a call, whether or not a group has used its exit here.
    pub(super) fn begin_any(&mut self, call: Behind) -> Arc<CallWatch> {
        self.behind(call).begin()
    }

    /// Count a session at an exit that groups use.
    pub(super) fn begin_session(&self, exit: OwnerScope) -> Option<Place> {
        let open = Arc::clone(self.open.get(&exit)?);
        open.fetch_add(1, Relaxed);
        Some(Place(open))
    }

    fn behind(&mut self, call: Behind) -> &Arc<ExitLoad> {
        if self.exits.len() >= self.sweep_at && !self.exits.contains_key(&call) {
            self.exits.retain(|_, load| {
                let now = load.now();
                Arc::strong_count(load) > 1
                    || ExitLoad::since(&load.used_at, now).is_some_and(|age| age < micros(FORGET))
            });
            self.open.retain(|_, open| Arc::strong_count(open) > 1);
            self.sweep_at = (self.exits.len() * 2).max(SWEEP);
        }
        let base = self.base;
        let open = &mut self.open;
        self.exits.entry(call).or_insert_with(|| {
            let load = ExitLoad::new(base, Arc::clone(open.entry(call.exit).or_default()));
            load.used_at.store(load.now(), Relaxed);
            Arc::new(load)
        })
    }

    /// Below `under`.
    fn throw(&mut self, under: usize) -> usize {
        self.dice ^= self.dice << 13;
        self.dice ^= self.dice >> 7;
        self.dice ^= self.dice << 17;
        // Divided before it is narrowed, which 32 bits would not hold.
        let under = u64::try_from(under).unwrap_or(u64::MAX).max(1);
        usize::try_from((self.dice >> 11) % under).unwrap_or(0)
    }

    /// The members in the order in which the call should ask for a place, and
    /// what is known of each. `members` are in turn.
    ///
    /// 1. The members of this relay that are due for a new try, of which the
    ///    call gets the first with a free place.
    /// 2. The member of this relay with the fewest unanswered calls and a free
    ///    place, unless it is overloaded beside the better one of two others
    ///    at random.
    /// 3. The other members of this relay, then those elsewhere.
    /// 4. Members that fail or are silent. The relay of such an exit tries it
    ///    again each second. Another relay does not: it comes back to the
    ///    exit once what it knows is old, after [`MEMORY`].
    pub(super) fn order(
        &mut self,
        tenant: Uuid,
        service: Uuid,
        members: &[Member],
    ) -> Vec<(Uuid, Known)> {
        let mut good_here = Vec::new();
        let mut good_there = Vec::new();
        let mut unknown = Vec::new();
        let mut bad = Vec::new();
        let mut due = Vec::new();
        let places = self.places;
        for &Member {
            device,
            here,
            epoch,
        } in members
        {
            let exit = OwnerScope::new(tenant, device);
            let exit = self.behind(Behind { exit, service });
            exit.belongs_to(epoch);
            let view = exit.view(here, places);
            match view.standing {
                Standing::Good if here => good_here.push((device, view)),
                Standing::Good | Standing::Unknown { free: true } => {
                    good_there.push((device, view));
                }
                Standing::Unknown { free: false } => unknown.push((device, view)),
                Standing::Bad { due: true, .. } if here => due.push((device, view)),
                Standing::Bad { .. } => bad.push((device, view)),
            }
        }
        // Stable, so that equal ones keep their turn.
        let busy = |(_, view): &(Uuid, View)| (view.full, view.unanswered);
        let fewest = |of: &mut Vec<(Uuid, View)>| of.sort_by_key(busy);
        fewest(&mut good_here);
        // An exit that has not shown it yet is taken for the slowest beside
        // it. Else each would let calls wait to find out the same.
        let shown = good_here.iter().map(|(_, view)| view.fits);
        let least = shown.filter(|&fits| fits > 0).min();
        if let (Some((_, view)), Some(least)) = (good_here.first_mut(), least)
            && view.fits == 0
        {
            view.fits = least;
        }
        // Those without a free place come last, and are no choice.
        good_there.sort_by_key(|(_, view)| view.full);
        let free = good_there.partition_point(|(_, view)| !view.full);
        let count = if free == 0 { good_there.len() } else { free };
        let other = (count > 0).then(|| {
            let one = self.throw(count);
            let two = (one + 1 + self.throw(count - 1)) % count;
            let better = if busy(&good_there[two]) < busy(&good_there[one]) {
                two
            } else {
                one
            };
            good_there.remove(better)
        });
        fewest(&mut good_there);
        fewest(&mut unknown);
        fewest(&mut bad);
        let rising = good_here.first().is_some_and(|(_, view)| view.rising);
        let more = self.throw(if rising { TRY_MORE } else { TRY_ONE_MORE }) == 0;
        let crosses = match (good_here.first(), &other) {
            (Some((_, here)), Some((_, there))) => overloaded(here, there, self.places, more),
            (None, _) => true,
            _ => false,
        };
        let mut order = Vec::with_capacity(members.len());
        // The call finds out about the first of these that has a place. Those
        // whose places all hang are passed over there, and must not keep the
        // ones behind them from their try.
        order.append(&mut due);
        if crosses {
            order.extend(other);
            order.append(&mut good_here);
        } else {
            order.append(&mut good_here);
            order.extend(other);
        }
        order.append(&mut good_there);
        order.append(&mut unknown);
        order.append(&mut bad);
        order
            .into_iter()
            .map(|(device, view)| {
                let known = match view.standing {
                    Standing::Good => Known::Good,
                    Standing::Unknown { .. } => Known::Unknown,
                    // Another relay's exit is never due here.
                    Standing::Bad { due: true, .. } if view.here => Known::Due,
                    Standing::Bad { trying: true, .. } => Known::Tried,
                    Standing::Bad { .. } => Known::Silent,
                };
                (device, known)
            })
            .collect()
    }
}

/// Whether a call should leave this relay's exit for the other one. This one
/// must have no place left, or have more unanswered calls than the other and
/// be likely to let this call wait: it has as many as have been seen to fit
/// side by side, or they fill half of its places. And that wait must cost more
/// than the other exit takes when nothing waits there. No wait is needed for
/// one that lately answers in less than half the time. Fewer than `DEEP` calls
/// here, or only one more than there, count only once calls here have been
/// seen to wait. `more` lets the call find out whether a few more fit.
fn overloaded(here: &View, there: &View, places: u32, more: bool) -> bool {
    if here.full || there.full {
        return !there.full;
    }
    if here.unanswered <= there.unanswered {
        return false;
    }
    let all = here.unanswered.saturating_mul(PART);
    // Whether a wait behind this many, in parts, costs more than going.
    let dearer = |fits: u32, waiting: u32| {
        let here = here.quickest.saturating_mul(u64::from(waiting));
        there.quickest.saturating_mul(u64::from(fits)) < here
    };
    let deep = DEEP.min(places / 2).max(1);
    if here.unanswered < deep || here.unanswered == there.unanswered + 1 {
        let (fits, half) = (here.fits, PART / 2);
        return !more
            && fits > 0
            && here.first_byte.is_some()
            && all.saturating_add(half) > fits
            && (there.first_byte.is_none()
                || dearer(fits, fits.saturating_add(all).saturating_sub(half)));
    }
    let (Some(_), Some(other)) = (here.first_byte, there.first_byte) else {
        return true;
    };
    if here.open >= places / 2 || other.saturating_mul(2) < here.quickest {
        return true;
    }
    let fits = here.fits.max(PART);
    let slack = if more { PART + fits / 8 } else { 0 };
    let waits = all.saturating_add(PART) > fits.saturating_add(slack);
    waits && dearer(fits, fits.saturating_add(all))
}

/// What this relay knows of an exit for a new call. The call finds out more,
/// unless it is [`Known::Good`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Known {
    Good,
    Unknown,
    /// It fails or is silent, and this call finds out whether it still does.
    Due,
    /// Another call finds that out now.
    Tried,
    /// It fails or is silent, and it is not its time to be tried.
    Silent,
}

impl Known {
    pub(super) fn may_answer(self) -> bool {
        matches!(self, Self::Good | Self::Unknown)
    }
}

/// The call finds out about an exit, see [`Loads::order`].
pub(super) fn finds_out(watch: Option<&Arc<CallWatch>>) {
    if let Some(watch) = watch {
        watch.try_again();
    }
}

#[cfg(test)]
#[path = "exit_load_tests.rs"]
mod tests;
