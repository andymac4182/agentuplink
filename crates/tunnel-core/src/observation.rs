//! Optional, bounded observations shared by embedded relays and exits.
//!
//! The host installs its own providers and chooses whether to record any of
//! these measurements. These are synchronous callbacks on the observed task.
//! Never block, perform I/O or panic here. Neither credentials nor free-form
//! error messages, peer names, routes or device identifiers enter this API.

use std::time::Duration;

macro_rules! vocabulary {
    ($name:ident { $($variant:ident => $label:literal),+ $(,)? }) => {
        /// Closed, low-cardinality values suitable for metric attributes.
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        #[non_exhaustive]
        pub enum $name { $($variant),+ }

        impl $name {
            /// Stable wire label for a host exporter.
            #[must_use]
            pub const fn name(self) -> &'static str {
                match self { $(Self::$variant => $label),+ }
            }
        }
    };
}

vocabulary!(Operation {
    Auth => "auth", Http => "http", Redis => "redis", Ownership => "ownership",
    Reconnect => "reconnect", Lifecycle => "lifecycle", Drain => "drain",
    Exit => "exit", Stream => "stream",
});

vocabulary!(Outcome {
    Success => "success", Denied => "denied", Error => "error", Start => "start",
    Stop => "stop", Inactive => "inactive", Active => "active",
    Terminating => "terminating", Forced => "forced",
});

/// Measurements for a single relay or supervisor. Do not add these gauges
/// across successive samples. A host running several supervisors must keep
/// separate current samples if it wants to aggregate them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Measurement {
    /// An observation with optional duration and byte counts. Zero means
    /// no duration or traffic was reported for this transition.
    Event(Operation, Outcome, Duration, u64),
    /// Current exits and in-flight logical streams.
    Active { exits: u64, streams: u64 },
    /// One final report per attempted drain, including incomplete drains.
    Drain {
        elapsed: Duration,
        idle: u64,
        cut: u64,
        complete: bool,
    },
}

/// Adapter for a host callback. Both the managed relay and the exit
/// supervisor accept this observer. Use the original observer traits for
/// raw lifecycle events or custom span construction.
#[derive(Clone, Copy)]
pub struct Recorder<F>(pub F);

impl<F: Fn(Measurement)> Recorder<F> {
    /// Submit a measurement to this host.
    pub fn record(&self, measurement: Measurement) {
        self.0(measurement);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_labels_and_local_delivery() {
        let received = std::cell::Cell::new(None);
        Recorder(|v| received.set(Some(v))).record(Measurement::Event(
            Operation::Reconnect,
            Outcome::Success,
            Duration::ZERO,
            0,
        ));
        let Some(Measurement::Event(op, result, _, _)) = received.get() else {
            panic!("missing event");
        };
        assert_eq!((op.name(), result.name()), ("reconnect", "success"));
    }
}
