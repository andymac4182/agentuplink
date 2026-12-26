//! Who has a connection open.  Anyone on the internet can open one, and
//! nobody is turned away for that: the longest there leaves instead, so that
//! neither strangers nor what a lost network left behind keep an app out.

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::Fingerprint;

/// Whose request is not read yet.  Nothing tells an app from a stranger here,
/// so these go by their age ([`crate::machine::ASK`]).  This is only a bound on
/// what they hold, far above the 48 streams that a relay carries to a machine.
const ARRIVING: usize = 1024;
/// The same, of those that came to the machine itself.  Each is a file that
/// the whole program has open, and a Mac allows it 256.  What an app asks for
/// is there as soon as its connection, so far fewer do.
pub(crate) const ARRIVING_DIRECTLY: usize = 64;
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
            Self::Stranger => STRANGERS,
            Self::Expected(_) | Self::App(_) => OF_ONE_APP,
        }
    }
}

#[derive(Debug)]
struct Place {
    number: u64,
    who: Who,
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
        self.all.push(Place { number, who, leave });
    }
}

#[derive(Debug, Default)]
pub(crate) struct Room(watch::Sender<Places>);

impl Room {
    pub(crate) fn enter(&self) -> Guest<'_> {
        self.enter_as(Who::Arriving)
    }

    /// Without a relay between.
    pub(crate) fn enter_directly(&self) -> Guest<'_> {
        self.enter_as(Who::ArrivingDirectly)
    }

    fn enter_as(&self, who: Who) -> Guest<'_> {
        let leave = CancellationToken::new();
        let mut number = 0;
        self.0.send_modify(|places| {
            number = places.next;
            places.next += 1;
            places.put(number, who, leave.clone());
        });
        Guest {
            room: self,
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
pub(crate) struct Guest<'a> {
    room: &'a Room,
    number: u64,
    leave: CancellationToken,
}

impl Guest<'_> {
    /// Its request is read, and came with the pass of an app or an invite, or
    /// with none.
    pub(crate) fn came(&self, with: Option<Fingerprint>) {
        self.put(with.map_or(Who::Stranger, Who::Expected));
    }

    /// It has shown who it is.
    pub(crate) fn is(&self, app: Fingerprint) {
        self.put(Who::App(app));
    }

    fn put(&self, who: Who) {
        if !self.leave.is_cancelled() {
            self.room
                .0
                .send_modify(|places| places.put(self.number, who, self.leave.clone()));
        }
    }

    /// Once somebody else needs the place.
    pub(crate) async fn has_to_leave(&self) {
        self.leave.cancelled().await;
    }
}

impl Drop for Guest<'_> {
    fn drop(&mut self) {
        self.room
            .0
            .send_modify(|places| places.all.retain(|place| place.number != self.number));
    }
}
