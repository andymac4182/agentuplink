//! Optional per-exchange observations independent of diagnostics retention.

use std::{
    fmt,
    sync::{
        Arc,
        atomic::{AtomicU16, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use tunnel_http_bridge::{ExchangeReport, HttpErrorCode};
use uuid::Uuid;

use super::{HttpBody, HttpHandlerError, HttpHandlerFuture};

/// Counts at the HTTP bridge's carrier boundary, including record framing.
/// These count accepted DATA bytes once. They do not count transport replay
/// or imply that the peer received them or that an operation took effect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct HttpExchangeSummary {
    pub elapsed: Duration,
    pub request_bytes: u64,
    pub response_bytes: u64,
    /// Status returned by the handler, even if sending the body failed.
    pub status: Option<u16>,
    /// A closed bridge failure code. No free-form messages.
    pub error: Option<&'static str>,
    /// True for a cancelled exchange or a task dropped without a final report.
    pub cancelled: bool,
    /// The bridge's execution classification. Absent on task abandonment.
    pub execution: Option<&'static str>,
}

/// One admitted HTTP exchange. Keep callbacks nonblocking and panic-free.
/// Host code can attach a tracing span to the future without installing a
/// subscriber or forwarding any inbound header. Never detach, replay or
/// replace the supplied operation.
pub trait HttpObservation: Send + Sync + 'static {
    /// Wrap the handler future, including its initial dispatch.
    fn instrument(&self, handler: HttpHandlerFuture) -> HttpHandlerFuture {
        handler
    }

    /// Called once, including on abandonment before dispatch.
    fn finish(&self, summary: HttpExchangeSummary);
}

type Start = dyn Fn(Option<Uuid>) -> Box<dyn HttpObservation> + Send + Sync;

/// Per-exchange observation factory. The optional relay operation UUID is
/// for linking logs and spans only. Never use it for authorization, as a
/// metric label or as an incoming trace parent. Request headers, service
/// names, paths, payloads and credentials never enter this API.
#[derive(Clone)]
pub struct HttpObserver(Arc<Start>);

impl fmt::Debug for HttpObserver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpObserver").finish_non_exhaustive()
    }
}

impl HttpObserver {
    pub fn new(
        start: impl Fn(Option<Uuid>) -> Box<dyn HttpObservation> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(start))
    }

    pub(crate) fn start(&self, operation: &str) -> Completion {
        let id = Uuid::try_parse(operation)
            .ok()
            .filter(|id| id.get_version_num() == 4 && id.get_variant() == uuid::Variant::RFC4122);
        Completion {
            exchange: Arc::new(Exchange {
                started: Instant::now(),
                observation: (self.0)(id),
                request: AtomicU64::new(0),
                response: AtomicU64::new(0),
                status: AtomicU16::new(0),
            }),
            report: None,
        }
    }
}

pub(crate) struct Exchange {
    started: Instant,
    observation: Box<dyn HttpObservation>,
    request: AtomicU64,
    response: AtomicU64,
    status: AtomicU16,
}

impl Exchange {
    pub(crate) fn request(&self, bytes: usize) {
        self.request.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) fn response(&self, bytes: usize) {
        self.response.fetch_add(bytes as u64, Ordering::Relaxed);
    }

    pub(crate) async fn instrument(
        &self,
        handler: HttpHandlerFuture,
    ) -> Result<http::Response<HttpBody>, HttpHandlerError> {
        let response = self.observation.instrument(handler).await?;
        self.status
            .store(response.status().as_u16(), Ordering::Relaxed);
        Ok(response)
    }
}

/// Lives in the exchange task itself, independently of any handler or
/// channel lifetime. Constructed before spawn so even a never-polled
/// exchange drops the guard.
pub(crate) struct Completion {
    pub(crate) exchange: Arc<Exchange>,
    report: Option<ExchangeReport>,
}

impl Completion {
    pub(crate) fn finish(mut self, report: ExchangeReport) {
        self.report = Some(report);
    }
}

impl Drop for Completion {
    fn drop(&mut self) {
        let exchange = &self.exchange;
        let error = self.report.and_then(|report| report.error);
        let status = exchange.status.load(Ordering::Relaxed);
        exchange.observation.finish(HttpExchangeSummary {
            elapsed: exchange.started.elapsed(),
            request_bytes: exchange.request.load(Ordering::Relaxed),
            response_bytes: exchange.response.load(Ordering::Relaxed),
            status: (status != 0).then_some(status),
            error: error.map(HttpErrorCode::as_str),
            cancelled: self.report.is_none() || error == Some(HttpErrorCode::Cancelled),
            execution: self.report.map(|report| report.execution.as_str()),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::OnceLock;
    use tunnel_http_bridge::{Execution, Outcome};

    tokio::task_local! {
        static HOST_CONTEXT: Uuid;
    }

    struct Observation {
        id: Option<Uuid>,
        result: Arc<OnceLock<HttpExchangeSummary>>,
    }

    impl HttpObservation for Observation {
        fn instrument(&self, handler: HttpHandlerFuture) -> HttpHandlerFuture {
            Box::pin(HOST_CONTEXT.scope(self.id.expect("relay UUID"), handler))
        }

        fn finish(&self, summary: HttpExchangeSummary) {
            self.result.set(summary).expect("only one finish");
        }
    }

    #[test]
    fn abandonment_before_dispatch_is_observed_without_untrusted_text() {
        let result = Arc::new(OnceLock::new());
        let output = result.clone();
        let factory = HttpObserver::new(move |id| {
            assert!(id.is_none());
            Box::new(Observation {
                id,
                result: output.clone(),
            })
        });
        drop(factory.start("not-a-relay-operation"));
        let summary = result.get().unwrap();
        assert!(summary.cancelled);
        assert_eq!(
            (summary.execution, summary.status, summary.error),
            (None, None, None)
        );
        assert_eq!((summary.request_bytes, summary.response_bytes), (0, 0));
    }

    #[tokio::test]
    async fn handler_scope_survives_yield_and_failure_has_only_a_closed_code() {
        let result = Arc::new(OnceLock::new());
        let output = result.clone();
        let factory = HttpObserver::new(move |id| {
            Box::new(Observation {
                id,
                result: output.clone(),
            })
        });
        let operation = Uuid::new_v4();
        let guard = factory.start(&operation.to_string());
        let call = async move {
            tokio::task::yield_now().await;
            assert_eq!(HOST_CONTEXT.get(), operation);
            Err(HttpHandlerError)
        };
        assert!(guard.exchange.instrument(Box::pin(call)).await.is_err());
        assert!(HOST_CONTEXT.try_with(|_| ()).is_err());
        guard.exchange.request(64);
        guard.exchange.response(12);
        guard.finish(ExchangeReport {
            request: Outcome::Complete,
            response: Outcome::Aborted,
            execution: Execution::Dispatched,
            error: Some(HttpErrorCode::StreamInterrupted),
            progress_expired: None,
            body_zstd: None,
        });
        let summary = result.get().unwrap();
        assert_eq!(
            summary.error,
            Some(HttpErrorCode::StreamInterrupted.as_str())
        );
        assert!(!summary.cancelled);
        assert_eq!(summary.execution, Some("dispatched"));
        assert_eq!((summary.request_bytes, summary.response_bytes), (64, 12));
    }
}
