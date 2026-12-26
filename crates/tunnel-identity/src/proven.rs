//! How a listener learns that a socket it passed on has proved its key.

use std::{fmt, sync::Arc};

/// A request extension for a device socket that proves its key after the
/// upgrade.
///
/// Whoever accepts the connection counts it against small shares for strangers
/// until then, and cannot see the proof itself.  The routes that check the
/// proof call [`Self::notify`] once it has verified and the device has its
/// permit.
#[derive(Clone)]
pub struct OnKeyProven(Arc<dyn Fn() + Send + Sync>);

impl OnKeyProven {
    /// Call `act` when the proof has verified.
    pub fn new(act: impl Fn() + Send + Sync + 'static) -> Self {
        Self(Arc::new(act))
    }

    /// The device behind the socket is genuine and has its place.
    pub fn notify(&self) {
        (self.0)();
    }
}

impl fmt::Debug for OnKeyProven {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("OnKeyProven")
    }
}
