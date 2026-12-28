//! What those may cost who come to the machine itself.  Everybody on its
//! network can, and nobody between turns them away, so all of it is bounded
//! before they have shown who they are.

use std::{
    collections::{HashMap, HashSet, VecDeque},
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use crate::{Fingerprint, pass::Known, share::Each};

/// Connections that are open and not in yet.  Each is a file, of which macOS
/// allows a program 256, and the way by the relay needs some of the same.
pub(crate) const ARRIVING: usize = 80;
/// Connections of apps that are in.
pub(crate) const INSIDE: usize = 64;
/// Of one app.  It has two, and a few more while its network changes, until
/// the machine notices that the old ones are gone.
pub(crate) const INSIDE_OF_ONE: usize = 8;
/// Handshakes at once.  Each costs a signature and a key exchange, and only
/// those with a pass get this far.  One that says nothing keeps its turn for five
/// seconds, so it takes 16 apps or links to hold all of these.
const AT_ONCE: usize = 32;
/// One after another, a second, and as many that may come together.
const EVERY: Duration = Duration::from_millis(50);
const TOGETHER: u32 = 40;
/// The same, of one app or invite.  An app comes with two connections, and with
/// two more when its network changed.  Whoever takes more holds only
/// themselves up.
const AT_ONCE_OF_ONE: usize = 2;
const EVERY_OF_ONE: Duration = Duration::from_millis(250);
const TOGETHER_OF_ONE: u32 = 6;
/// Longer than this nobody waits for a turn.  They are turned away, and an app
/// goes by the relay or asks again.
const PATIENCE: Duration = Duration::from_secs(1);
/// How many requests of one app or invite are known again.  A restart forgets
/// them, and whoever repeats one then gets as far as TLS, where they lack the
/// secret that belongs to it.
const REMEMBERED: usize = 512;
/// The same, of those who only hear why they come in no more.
const PAST_EVERY: Duration = Duration::from_millis(500);
const PAST_TOGETHER: u32 = 4;

/// Taken before a connection is accepted, and given back once it is closed or
/// its app is in.
#[derive(Debug)]
pub struct Place {
    _held: OwnedSemaphorePermit,
    port: Option<Arc<DirectActivity>>,
}

/// Activity on one temporary listener. An entire visit can fall between
/// two of the listener owner's checks.
#[derive(Debug, Default)]
pub struct DirectActivity {
    // A hold spans the welcome write and the entire visit. Idle expiry
    // can take the gate only with no holds and no unobserved departure.
    gate: AtomicUsize,
    connected: AtomicUsize,
}

impl DirectActivity {
    const CLOSED: usize = 1;
    const DEPARTED: usize = 2;
    const HOLD: usize = 4;

    /// Called by the listener owner. Pending handshakes never count.
    #[must_use]
    pub fn used_since_last_check(&self) -> bool {
        self.connected.load(Ordering::Acquire) != 0
            || self.gate.fetch_and(!Self::DEPARTED, Ordering::AcqRel) & Self::DEPARTED != 0
    }

    /// At the idle deadline, race a welcome for the same gate. If a visit
    /// came and went since the check, the owner must observe it first.
    #[must_use]
    pub fn close_if_idle(&self) -> bool {
        self.gate
            .compare_exchange(0, Self::CLOSED, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Address loss, sleep and shutdown override even an active visit.
    pub fn close(&self) {
        self.gate.fetch_or(Self::CLOSED, Ordering::AcqRel);
    }
}

impl Place {
    /// Attribute an admitted connection to the listener that accepted it.
    pub fn track(&mut self, port: &Arc<DirectActivity>) {
        self.port = Some(port.clone());
    }

    /// Called with the app's inside permits, before the first welcome byte.
    pub(crate) fn reserve(&self) -> io::Result<Option<Visit>> {
        let Some(port) = &self.port else {
            return Ok(None);
        };
        port.gate
            .try_update(Ordering::AcqRel, Ordering::Acquire, |gate| {
                (gate & DirectActivity::CLOSED == 0).then_some(gate + DirectActivity::HOLD)
            })
            .map_err(|_| io::ErrorKind::ConnectionAborted)?;
        Ok(Some(Visit {
            port: port.clone(),
            admitted: false,
        }))
    }
}

pub(crate) struct Visit {
    port: Arc<DirectActivity>,
    admitted: bool,
}

impl Visit {
    pub(crate) fn admit(&mut self) {
        self.port.connected.fetch_add(1, Ordering::Release);
        self.admitted = true;
    }
}

impl Drop for Visit {
    fn drop(&mut self) {
        if self.admitted {
            self.port
                .gate
                .fetch_or(DirectActivity::DEPARTED, Ordering::Release);
            self.port.connected.fetch_sub(1, Ordering::Release);
        }
        // A failed or cancelled welcome releases only its hold.
        self.port
            .gate
            .fetch_sub(DirectActivity::HOLD, Ordering::Release);
    }
}

#[derive(Debug)]
pub(crate) struct Bounds {
    arriving: Arc<Semaphore>,
    inside: Arc<Semaphore>,
    inside_of_one: Each,
    at_once: Arc<Semaphore>,
    pace: Pace,
    past: Pace,
    each: watch::Sender<HashMap<Fingerprint, Share>>,
}

/// What one app or invite has for itself.
#[derive(Clone, Debug)]
struct Share {
    at_once: Arc<Semaphore>,
    pace: Pace,
    /// How its last connections began, so that who read one on the network
    /// cannot use it again.  No app begins two alike.  Nobody can make the
    /// machine forget what another came with.
    used: VecDeque<Fingerprint>,
}

impl Share {
    fn new() -> Self {
        Self {
            at_once: Arc::new(Semaphore::new(AT_ONCE_OF_ONE)),
            pace: Pace::new(EVERY_OF_ONE, TOGETHER_OF_ONE),
            used: VecDeque::new(),
        }
    }
}

/// A handshake's turn, until this is dropped.
#[derive(Debug)]
pub(crate) struct Handshake {
    _of_one: OwnedSemaphorePermit,
    _of_all: OwnedSemaphorePermit,
}

/// A direct connection reserves its app's place and a machine-wide place
/// before the machine promises it can serve requests.
pub(crate) type Inside = [OwnedSemaphorePermit; 2];

/// So many a time, and some at once after a quiet while.
#[derive(Clone, Debug)]
struct Pace {
    /// When the next would be due if all had come one after another.
    due: Arc<watch::Sender<Instant>>,
    every: Duration,
    together: u32,
}

impl Pace {
    fn new(every: Duration, together: u32) -> Self {
        Self {
            due: Arc::new(watch::Sender::new(Instant::now())),
            every,
            together,
        }
    }

    /// How long to wait for a turn, which is taken with this if `wait` says
    /// that so long is fine.
    fn turn(&self, fine: impl Fn(Duration) -> bool) -> Option<Duration> {
        let (now, mut wait) = (Instant::now(), None);
        self.due.send_if_modified(|due| {
            let next = (*due).max(now) + self.every;
            let longer = next.saturating_duration_since(now + self.every * self.together);
            if !fine(longer) {
                return false;
            }
            wait = Some(longer);
            *due = next;
            true
        });
        wait
    }

    /// Wait for a turn, if that is not too long.  Whoever leaves meanwhile
    /// gives it back.
    async fn wait(&self) -> Option<()> {
        let wait = self.turn(|wait| wait <= PATIENCE)?;
        let mut taken = Taken {
            pace: self,
            came: false,
        };
        tokio::time::sleep(wait).await;
        taken.came = true;
        Some(())
    }
}

struct Taken<'a> {
    pace: &'a Pace,
    came: bool,
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        if !self.came {
            self.pace.due.send_modify(|due| *due -= self.pace.every);
        }
    }
}

impl Bounds {
    pub(crate) fn new() -> Self {
        let of = |many| Arc::new(Semaphore::new(many));
        Self {
            arriving: of(ARRIVING),
            inside: of(INSIDE),
            inside_of_one: Each::new(INSIDE_OF_ONE),
            at_once: of(AT_ONCE),
            pace: Pace::new(EVERY, TOGETHER),
            past: Pace::new(PAST_EVERY, PAST_TOGETHER),
            each: watch::Sender::default(),
        }
    }

    /// Waits for as long as all are taken.
    pub(crate) async fn place(&self) -> Place {
        match self.arriving.clone().acquire_owned().await {
            Ok(permit) => Place {
                _held: permit,
                port: None,
            },
            // Nobody closes it.
            Err(_) => std::future::pending().await,
        }
    }

    /// `None` when `app` has all that it may have, or all are taken.  Such an
    /// app goes by the relay.
    pub(crate) fn inside(&self, app: Fingerprint) -> Option<Inside> {
        let of_one = self.inside_of_one.of(app).try_acquire_owned().ok()?;
        let of_all = self.inside.clone().try_acquire_owned().ok()?;
        Some([of_one, of_all])
    }

    pub(crate) fn count_inside(&self) -> usize {
        INSIDE.saturating_sub(self.inside.available_permits())
    }

    /// Whether nobody came with this before.  `first` is how the TLS of `id`
    /// begins, who is one of `known`.
    pub(crate) fn first_time(&self, id: Fingerprint, first: &[u8], known: &[Known]) -> bool {
        let first = Fingerprint::of(first);
        self.each.send_if_modified(|each| {
            // One of each app or link, and of none that is gone.
            if each.len() >= known.len() {
                let known: HashSet<_> = known.iter().map(|it| it.id).collect();
                each.retain(|id, _| known.contains(id));
            }
            let used = &mut each.entry(id).or_insert_with(Share::new).used;
            if used.contains(&first) {
                return false;
            }
            used.truncate(REMEMBERED - 1);
            used.push_front(first);
            true
        })
    }

    /// A handshake's turn for this app or invite.  `None` when it would have to
    /// wait too long.  Its own share comes first, so whoever asks for more than
    /// that takes nothing from the others.
    pub(crate) async fn handshake(&self, id: Fingerprint) -> Option<Handshake> {
        let share = self.each.borrow().get(&id).cloned()?;
        let turn = async {
            share.pace.wait().await?;
            let of_one = share.at_once.acquire_owned().await.ok()?;
            let of_all = self.at_once.clone().acquire_owned().await.ok()?;
            self.pace.wait().await?;
            Some(Handshake {
                _of_one: of_one,
                _of_all: of_all,
            })
        };
        tokio::time::timeout(PATIENCE, turn).await.ok()?
    }

    /// Whether one of those who come in no more has a turn now.
    pub(crate) fn past(&self) -> bool {
        self.past.turn(|wait| wait.is_zero()).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn only_admitted_visits_count_even_if_they_end_between_checks() {
        let bounds = Bounds::new();
        let port = Arc::new(DirectActivity::default());
        let arriving = async || {
            let mut place = bounds.place().await;
            place.track(&port);
            place
        };
        drop(arriving().await);
        assert!(!port.used_since_last_check());
        let admitted = async || {
            let mut visit = arriving().await.reserve().unwrap().unwrap();
            visit.admit();
            visit
        };
        drop(admitted().await);
        assert!(!port.close_if_idle());
        assert!(port.used_since_last_check());
        assert!(!port.used_since_last_check());
        let (first, second) = (admitted().await, admitted().await);
        drop(first);
        assert!(port.used_since_last_check());
        assert!(port.used_since_last_check());
        drop(second);
        assert!(port.used_since_last_check());
        assert!(!port.used_since_last_check());
        assert!(port.close_if_idle());
        assert!(arriving().await.reserve().is_err());
    }

    #[test]
    fn some_come_at_once_and_the_rest_one_after_another() {
        let pace = Pace::new(Duration::from_secs(1), 3);
        let waits: Vec<_> = (0..5).filter_map(|_| pace.turn(|_| true)).collect();
        assert!(waits[..3].iter().all(Duration::is_zero), "{waits:?}");
        for (wait, seconds) in waits[3..].iter().zip([1.0, 2.0]) {
            assert!((wait.as_secs_f64() - seconds).abs() < 0.1, "{waits:?}");
        }
        // Who would have to wait and does not takes no turn.
        assert!(pace.turn(|wait| wait.is_zero()).is_none());
        let next = pace.turn(|_| true).unwrap();
        assert!((next.as_secs_f64() - 3.0).abs() < 0.1, "{next:?}");
    }

    fn known(ids: &[Fingerprint]) -> Vec<Known> {
        let one = |id: &Fingerprint| Known::new(*id, false, &crate::pass::PassKey::of(&id.0));
        ids.iter().map(one).collect()
    }

    #[test]
    fn each_is_good_once_whatever_others_come_with() {
        let (bounds, ids) = (
            Bounds::new(),
            [Fingerprint::of(b"a"), Fingerprint::of(b"b")],
        );
        let (both, [a, b]) = (known(&ids), ids);
        assert!(bounds.first_time(a, b"0", &both) && !bounds.first_time(a, b"0", &both));
        for n in 1..REMEMBERED * 10 {
            assert!(bounds.first_time(b, &n.to_be_bytes(), &both));
        }
        assert!(!bounds.first_time(a, b"0", &both));
        assert_eq!(bounds.each.borrow()[&b].used.len(), REMEMBERED);
        // Of one that is gone nothing stays.
        assert!(bounds.first_time(a, b"1", &both[..1]));
        assert_eq!(bounds.each.borrow().len(), 1);
    }

    #[test]
    fn one_app_has_few_places_inside_and_gets_them_back() {
        let (bounds, a) = (Bounds::new(), Fingerprint::of(b"a"));
        let mut held: Vec<_> = (0..INSIDE_OF_ONE).map(|_| bounds.inside(a)).collect();
        assert!(held.iter().all(Option::is_some));
        assert!(bounds.inside(a).is_none());
        held.pop();
        assert!(bounds.inside(a).is_some());
        // The others have the rest, and none of it was lost to those refused.
        let others = (0..INSIDE - held.len()).map(|n| Fingerprint::of(&n.to_be_bytes()));
        held.extend(others.map(|app| bounds.inside(app)));
        assert!(held.iter().all(Option::is_some));
        assert!(bounds.inside(Fingerprint::of(b"b")).is_none());
    }

    /// Those who say nothing keep their turns, and there is one more for an
    /// app that comes meanwhile.
    #[tokio::test(start_paused = true)]
    async fn many_that_say_nothing_leave_a_turn_for_another() {
        let bounds = Bounds::new();
        let ids: Vec<_> = (0..16_u8).map(|n| Fingerprint::of(&[n])).collect();
        let all = known(&ids);
        assert!(ids.iter().all(|id| bounds.first_time(*id, b"0", &all)));
        let mut held = Vec::new();
        for id in &ids[..15] {
            for _ in 0..AT_ONCE_OF_ONE {
                held.push(bounds.handshake(*id).await.unwrap());
            }
        }
        assert!(bounds.handshake(ids[15]).await.is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn whoever_asks_too_much_holds_up_only_themselves() {
        let (bounds, ids) = (
            Bounds::new(),
            [Fingerprint::of(b"a"), Fingerprint::of(b"b")],
        );
        let (both, [a, b]) = (known(&ids), ids);
        assert!(bounds.first_time(a, b"0", &both) && bounds.first_time(b, b"0", &both));
        // Its own share of turns at once, and then it waits in vain.
        let held = [bounds.handshake(a).await, bounds.handshake(a).await];
        assert!(held.iter().all(Option::is_some));
        let began = tokio::time::Instant::now();
        assert!(bounds.handshake(a).await.is_none());
        assert_eq!(began.elapsed(), PATIENCE);
        assert!(bounds.handshake(b).await.is_some());
        drop(held);

        // Nobody who left or was turned away moves the next turn on.
        let due = |id: Fingerprint| *bounds.each.borrow()[&id].pace.due.borrow();
        let all = *bounds.pace.due.borrow();
        for _ in 0..1_000 {
            let _left = tokio::time::timeout(Duration::ZERO, bounds.handshake(a)).await;
        }
        let most = EVERY_OF_ONE * (TOGETHER_OF_ONE + 4);
        assert!(due(a) <= Instant::now() + most, "of one");
        assert!(*bounds.pace.due.borrow() <= all.max(Instant::now()) + EVERY * 8);
        assert!(bounds.handshake(b).await.is_some());
    }
}
