//! Optional host instrumentation shared by supervised and one-shot exits.

use crate::{
    ClientExtensions, HttpExchangeSummary, HttpHandlerFuture, HttpObservation,
    observation::{Measurement, Operation, Outcome, Recorder},
};
use std::sync::Arc;
use tracing::Instrument;

struct Exchange<F> {
    span: tracing::Span,
    recorder: Arc<Recorder<F>>,
}

fn outcome(status: Option<u16>, failed: bool) -> Outcome {
    if !failed && matches!(status, Some(200..=399)) {
        Outcome::Success
    } else {
        Outcome::Error
    }
}

impl<F: Fn(Measurement) + Send + Sync + 'static> HttpObservation for Exchange<F> {
    fn instrument(&self, handler: HttpHandlerFuture) -> HttpHandlerFuture {
        Box::pin(handler.instrument(self.span.clone()))
    }

    fn finish(&self, summary: HttpExchangeSummary) {
        let result = outcome(summary.status, summary.cancelled || summary.error.is_some());
        let bytes = summary.request_bytes.saturating_add(summary.response_bytes);
        self.span.in_scope(|| {
            self.recorder.record(Measurement::Event(
                Operation::Http,
                result,
                summary.elapsed,
                bytes,
            ));
        });
    }
}

impl ClientExtensions {
    /// Install a bounded HTTP observer on every supervised session. This
    /// replaces any earlier HTTP observer, just like [`Self::with_http_observer`].
    /// The handler runs in a new root span. The optional operation UUID is
    /// a span field only. No client headers become trace parents or labels.
    /// The host owns the subscriber, exporters and synchronous callback.
    #[must_use]
    pub fn with_http_measurements<F>(self, recorder: Recorder<F>) -> Self
    where
        F: Fn(Measurement) + Send + Sync + 'static,
    {
        let recorder = Arc::new(recorder);
        self.with_http_observer(move |operation| Box::new(Exchange {
            span: tracing::info_span!(target: "agentuplink", parent: None, "agentuplink.exit.http", operation_id = ?operation),
            recorder: Arc::clone(&recorder),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unfinished_bodies_and_cancelled_requests_are_errors_even_after_headers() {
        for status in [Some(200), Some(399)] {
            assert_eq!(outcome(status, false), Outcome::Success);
            assert_eq!(outcome(status, true), Outcome::Error);
        }
        for status in [None, Some(199), Some(400), Some(503)] {
            assert_eq!(outcome(status, false), Outcome::Error);
        }
    }
}
