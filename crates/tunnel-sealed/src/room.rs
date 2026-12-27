//! Who has a connection open.  Anyone on the internet can open one, and
//! nobody is turned away for that: the longest there leaves instead, so that
//! neither strangers nor what a lost network left behind keep an app out.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::Fingerprint;

/// Whose request is not read yet.  Nothing tells an app from a stranger here,
/// so these go by their age ([`crate::machine::ASK`]).  This is only a bound on
/// what they hold, far above the 48 streams that a relay carries to a machine.
const ARRIVING: usize = 1024;
/// The same, of those that came to the machine itself.  What an app asks for
/// is there as soon as its connection, so far fewer do.  Those here and those
/// below leave places free of the [`crate::direct::ARRIVING`].
const ARRIVING_DIRECTLY: usize = 48;
/// Each of those has at least this long to ask, however fast others come.  With
/// 3 ms an app on a busy computer was now and then too late.
const TO_ASK: Duration = Duration::from_millis(10);
/// Those whose pass is being compared.
const UNPROVEN: usize = 16;
/// Removed apps and those with a used link.
const PAST: usize = 4;
/// Those that nothing is known of.  An app that the machine knows says so with
/// its request ([`crate::pass`]) and is none of them, so this is far fewer
/// than the relay carries to one machine at once: a crowd of them never takes
/// all of that.
pub(crate) const STRANGERS: usize = 16;
/// Of one app.  It has two, and more for a moment when it comes back.
pub(crate) const OF_ONE_APP: usize = 32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Who {
    Arriving,
    ArrivingDirectly,
    /// Came directly with something that may be a pass.  Those who sent nothing
    /// are not to push it out while that is looked up.
    Unproven,
    /// Came with a pass of an app that was removed, or of a link that is used.
    /// It only wants to hear so.
    Past,
    Stranger,
    /// Came with the pass of this app, or of this invite.  Whoever repeats a
    /// pass takes places here, and never one of an app that is in.
    Expected(Fingerprint),
    /// Has shown that it is this app.
    App(Fingerprint),
}

impl Who {
    const fn most(self) -> usize {
        match self {
            Self::Arriving => ARRIVING,
            Self::ArrivingDirectly => ARRIVING_DIRECTLY,
            Self::Unproven => UNPROVEN,
            Self::Past => PAST,
            Self::Stranger => STRANGERS,
            Self::Expected(_) | Self::App(_) => OF_ONE_APP,
        }
    }
}

#[derive(Debug)]
struct Place {
    number: u64,
    who: Who,
    since: Instant,
    leave: CancellationToken,
}

#[derive(Debug, Default)]
struct Places {
    next: u64,
    /// The longest there first.
    all: Vec<Place>,
}

impl Places {
    /// Give `number` a place as `who`, instead of the one it had.  Of those
    /// like it, the longest there leaves when there is no room.
    fn put(&mut self, number: u64, who: Who, leave: CancellationToken) {
        self.all.retain(|place| place.number != number);
        while self.all.iter().filter(|place| place.who == who).count() >= who.most() {
            let Some(oldest) = self.all.iter().position(|place| place.who == who) else {
                break;
            };
            self.all.remove(oldest).leave.cancel();
        }
        self.all.push(Place {
            number,
            who,
            since: Instant::now(),
            leave,
        });
    }
}

#[derive(Debug, Default)]
pub(crate) struct Room(Arc<watch::Sender<Places>>);

impl Room {
    pub(crate) fn enter(&self) -> Guest {
        self.enter_as(Who::Arriving)
    }

    /// Until one more can come directly and push out nobody who had no time to
    /// ask.
    pub(crate) async fn time_to_ask(&self) {
        let directly = |place: &&Place| place.who == Who::ArrivingDirectly;
        let oldest = {
            let places = self.0.borrow();
            let mut those = places.all.iter().filter(directly);
            let oldest = those.next().map(|place| place.since);
            oldest.filter(|_| those.count() + 1 >= ARRIVING_DIRECTLY)
        };
        let wait = oldest.map(|since| TO_ASK.saturating_sub(since.elapsed()));
        // Even a sleep of no time lasts until the timer's next tick.  On Windows
        // that is 15 ms, and it would be that for each one of a crowd.
        if let Some(wait) = wait.filter(|wait| !wait.is_zero()) {
            tokio::time::sleep(wait).await;
        }
    }

    /// Without a relay between.
    pub(crate) fn enter_directly(&self) -> Guest {
        self.enter_as(Who::ArrivingDirectly)
    }

    fn enter_as(&self, who: Who) -> Guest {
        let leave = CancellationToken::new();
        let mut number = 0;
        self.0.send_modify(|places| {
            number = places.next;
            places.next += 1;
            places.put(number, who, leave.clone());
        });
        Guest {
            places: self.0.clone(),
            number,
            leave,
        }
    }

    #[cfg(test)]
    pub(crate) fn guests(&self) -> usize {
        self.0.borrow().all.len()
    }
}

/// One connection's place, until it is dropped.
#[derive(Debug)]
pub(crate) struct Guest {
    places: Arc<watch::Sender<Places>>,
    number: u64,
    leave: CancellationToken,
}

impl Guest {
    /// Its request is read, and may have come with a pass.
    pub(crate) fn may_be_expected(&self) {
        self.put(Who::Unproven);
    }

    /// Its request is read, and came with the pass of an app or an invite, or
    /// with none.
    pub(crate) fn came(&self, with: Option<Fingerprint>) {
        self.put(with.map_or(Who::Stranger, Who::Expected));
    }

    /// Its request is read, and came with a pass that lets nobody in any more.
    pub(crate) fn is_past(&self) {
        self.put(Who::Past);
    }

    /// It has shown who it is.
    pub(crate) fn is(&self, app: Fingerprint) {
        self.put(Who::App(app));
    }

    fn put(&self, who: Who) {
        if !self.leave.is_cancelled() {
            self.places
                .send_modify(|places| places.put(self.number, who, self.leave.clone()));
        }
    }

    /// Once somebody else needs the place.
    pub(crate) async fn has_to_leave(&self) {
        self.leave.cancelled().await;
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        self.places
            .send_modify(|places| places.all.retain(|place| place.number != self.number));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A crowd that is slow to ask costs the next one no wait: not even until
    /// the timer's next tick, which is 15 ms on Windows.
    #[tokio::test]
    async fn nobody_waits_for_those_who_had_their_time() {
        let room = Room::default();
        let crowd: Vec<_> = (0..ARRIVING_DIRECTLY)
            .map(|_| room.enter_directly())
            .collect();
        tokio::time::sleep(TO_ASK * 2).await;
        tokio::select! {
            biased;
            () = room.time_to_ask() => {}
            () = std::future::ready(()) => panic!("it waits, and all had their time"),
        }
        drop(crowd);
    }
}
