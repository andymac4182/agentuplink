//! Optional OpenTelemetry metrics adapter for host-installed providers.
//!
//! Construct this recorder from a [`Meter`](opentelemetry::metrics::Meter)
//! supplied by the host. It does not install a provider, configure an
//! exporter, or change global OpenTelemetry state. All metric attributes are
//! drawn from the closed [`Operation`] and [`Outcome`] vocabularies or the
//! fixed drain reasons below.

use std::{sync::Arc, time::Duration};

use opentelemetry::{KeyValue, metrics::Meter};

use super::{Measurement, Operation, Outcome, Recorder};

type EventCallback = dyn Fn(Operation, Outcome, Duration, u64) + Send + Sync + 'static;

/// Records observations into instruments from a host-owned meter.
///
/// The optional callback receives one normalized tuple per event or drain,
/// matching [`Measurement::normalized_event`]. It can feed the host's own
/// bounded log path. The callback runs synchronously alongside the recording
/// observer and must not block, perform I/O, or panic.
#[derive(Clone)]
pub struct MetricsRecorder {
    operations: opentelemetry::metrics::Counter<u64>,
    duration: opentelemetry::metrics::Histogram<f64>,
    bytes: opentelemetry::metrics::Counter<u64>,
    exits: opentelemetry::metrics::Gauge<u64>,
    streams: opentelemetry::metrics::Gauge<u64>,
    released: opentelemetry::metrics::Counter<u64>,
    on_event: Option<Arc<EventCallback>>,
}

impl MetricsRecorder {
    /// Create metric instruments from a host-owned meter without installing
    /// or changing any global provider.
    #[must_use]
    pub fn new(meter: Meter) -> Self {
        Self::build(meter, None)
    }

    /// Create metric instruments and notify the host once for every event or
    /// drain using normalized `(operation, outcome, duration, bytes)` fields.
    /// Load gauge samples do not invoke the callback.
    #[must_use]
    pub fn with_event_callback<F>(meter: Meter, callback: F) -> Self
    where
        F: Fn(Operation, Outcome, Duration, u64) + Send + Sync + 'static,
    {
        Self::build(meter, Some(Arc::new(callback)))
    }

    fn build(meter: Meter, on_event: Option<Arc<EventCallback>>) -> Self {
        Self {
            operations: meter.u64_counter("agentuplink.operations").build(),
            duration: meter
                .f64_histogram("agentuplink.duration")
                .with_unit("s")
                .build(),
            bytes: meter
                .u64_counter("agentuplink.bytes")
                .with_unit("By")
                .build(),
            exits: meter.u64_gauge("agentuplink.exits.active").build(),
            streams: meter.u64_gauge("agentuplink.streams.active").build(),
            released: meter.u64_counter("agentuplink.drain.released").build(),
            on_event,
        }
    }

    /// Record one host observation.
    pub fn record(&self, measurement: Measurement) {
        match measurement {
            Measurement::Active { exits, streams } => {
                self.exits.record(exits, &[]);
                self.streams.record(streams, &[]);
                return;
            }
            Measurement::Drain { idle, cut, .. } => {
                self.released.add(idle, &[KeyValue::new("reason", "idle")]);
                self.released.add(cut, &[KeyValue::new("reason", "forced")]);
            }
            Measurement::Event(..) => {}
        }

        let Some((operation, outcome, elapsed, bytes)) = measurement.normalized_event() else {
            return;
        };
        let attributes = [
            KeyValue::new("operation", operation.name()),
            KeyValue::new("outcome", outcome.name()),
        ];
        self.operations.add(1, &attributes);
        self.duration.record(elapsed.as_secs_f64(), &attributes);
        if bytes > 0 {
            self.bytes.add(bytes, &attributes);
        }
        if let Some(callback) = &self.on_event {
            callback(operation, outcome, elapsed, bytes);
        }
    }

    /// Build a callback accepted by the existing relay and exit observers.
    #[must_use]
    pub fn recorder(&self) -> Recorder<impl Fn(Measurement) + Clone + Send + Sync + 'static> {
        let recorder = self.clone();
        Recorder(move |measurement| recorder.record(measurement))
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::mpsc, time::Duration};

    use opentelemetry::global;

    use super::*;

    #[test]
    fn recorder_callback_sees_one_normalized_drain_and_event() {
        let (send, receive) = mpsc::channel();
        let recorder = MetricsRecorder::with_event_callback(global::meter("observation-test"), {
            move |operation, outcome, elapsed, bytes| {
                send.send((operation, outcome, elapsed, bytes))
                    .expect("test receiver remains open");
            }
        });

        recorder.record(Measurement::Event(
            Operation::Http,
            Outcome::Success,
            Duration::from_millis(4),
            12,
        ));
        recorder.record(Measurement::Drain {
            elapsed: Duration::from_millis(8),
            idle: 1,
            cut: 0,
            complete: true,
        });
        recorder.record(Measurement::Active {
            exits: 1,
            streams: 3,
        });

        assert_eq!(
            receive.try_iter().collect::<Vec<_>>(),
            [
                (
                    Operation::Http,
                    Outcome::Success,
                    Duration::from_millis(4),
                    12,
                ),
                (
                    Operation::Drain,
                    Outcome::Success,
                    Duration::from_millis(8),
                    0,
                ),
            ]
        );
    }
}
