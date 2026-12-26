//! Who has a connection open.  Anyone on the internet can open one, and
//! nobody is turned away for that: the longest there leaves instead, so that
//! neither strangers nor what a lost network left behind keep an app out.

use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::Fingerprint;

/// Those that have not shown who they are.  A crowd has to come faster than
/// this many in the time one app needs for that, or it changes nothing.
pub(crate) const STRANGERS: usize = 128;
/// Of one app.  It has one, and more for a moment when it comes back.
pub(crate) const OF_ONE_APP: usize = 32;

#[derive(Debug)]
struct Place {
    number: u64,
    app: Option<Fingerprint>,
    leave: CancellationToken,
}

#[derive(Debug, Default)]
struct Places {
    next: u64,
    /// The longest there first.
    all: Vec<Place>,
}

impl Places {
    /// Make room for one more of `app`, or of the strangers.
    fn make_room(&mut self, app: Option<Fingerprint>, most: usize) {
        while self.all.iter().filter(|place| place.app == app).count() >= most {
            let Some(oldest) = self.all.iter().position(|place| place.app == app) else {
                return;
            };
            self.all.remove(oldest).leave.cancel();
        }
    }
}

#[derive(Debug, Default)]
pub(crate) struct Room(watch::Sender<Places>);

impl Room {
    pub(crate) fn enter(&self) -> Guest<'_> {
        let leave = CancellationToken::new();
        let mut number = 0;
        self.0.send_modify(|places| {
            places.make_room(None, STRANGERS);
            number = places.next;
            places.next += 1;
            places.all.push(Place {
                number,
                app: None,
                leave: leave.clone(),
            });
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
    /// No stranger any longer.
    pub(crate) fn is(&self, app: Fingerprint) {
        self.room.0.send_modify(|places| {
            let Some(at) = places.all.iter().position(|it| it.number == self.number) else {
                return;
            };
            let mut place = places.all.remove(at);
            place.app = Some(app);
            places.make_room(place.app, OF_ONE_APP);
            places.all.push(place);
        });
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
