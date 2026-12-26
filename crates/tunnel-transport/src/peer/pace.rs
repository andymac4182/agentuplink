//! How much of what relays send on one TCP connection waits outside the task
//! that chooses the order.

use std::time::Duration;

use tokio::time::Instant;

/// Sets how many unsent bytes the kernel takes on one connection.
pub(super) type SetUnsent = Box<dyn Fn(u32) + Send>;

/// How much is put together before it is written, on a link that takes it at
/// once.
const WRITE_BYTES: usize = 64 * 1024;
/// The least of it on a slow one.
const LEAST_WRITE_BYTES: usize = 4 * 1024;
/// Unsent bytes the kernel holds on a fast link.
const UNSENT_BYTES: usize = 128 * 1024;
/// How long the bytes of large calls may take to leave this process and the
/// kernel, because a small call waits behind them.
const AHEAD: Duration = Duration::from_millis(2);
/// How long a link's speed is measured before it counts.
const MEASURED: Duration = Duration::from_millis(20);

/// How much may be under way below this task: enough to keep the link busy,
/// and little enough that a small call soon gets its turn. TCP sends in
/// order, so nothing passes what the kernel already has.
pub(super) struct Pace {
    set_unsent: Option<SetUnsent>,
    /// What the kernel was told.
    unsent: usize,
    began: Instant,
    /// How long writes were under way, and how much they were.
    busy: Duration,
    bytes: usize,
    /// The link has not taken all it was given at some time since then.
    pub(super) waited: bool,
}

impl Pace {
    pub(super) fn new(set_unsent: Option<SetUnsent>) -> Self {
        Self {
            set_unsent,
            unsent: UNSENT_BYTES,
            began: Instant::now(),
            busy: Duration::ZERO,
            bytes: 0,
            waited: false,
        }
    }

    pub(super) fn write_bytes(&self) -> usize {
        self.unsent.clamp(LEAST_WRITE_BYTES, WRITE_BYTES)
    }

    /// Something is about to be written, and nothing was under way.
    pub(super) fn begin(&mut self) {
        self.began = Instant::now();
    }

    /// Everything went out, `bytes` of it since it began.
    pub(super) fn wrote(&mut self, bytes: usize) {
        self.bytes += bytes;
        self.busy += self.began.elapsed();
        if self.busy < MEASURED {
            return;
        }
        if self.waited {
            let ahead = self.bytes as f64 * AHEAD.as_secs_f64() / self.busy.as_secs_f64();
            self.keep(ahead as usize);
        } else {
            self.keep(2 * self.unsent);
        }
        self.busy = Duration::ZERO;
        self.bytes = 0;
        self.waited = false;
    }

    fn keep(&mut self, bytes: usize) {
        let unsent = bytes
            .next_power_of_two()
            .clamp(LEAST_WRITE_BYTES, UNSENT_BYTES);
        if unsent != self.unsent {
            self.unsent = unsent;
            if let Some(set) = &self.set_unsent {
                set(u32::try_from(unsent).unwrap_or(u32::MAX));
            }
        }
    }
}
