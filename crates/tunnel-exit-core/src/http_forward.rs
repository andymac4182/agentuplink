//! Bounded HTTP, raw-stream, and status-projection interfaces for the M2
//! device runtime.
//!
//! `tunnel-exit-core` depends only on these traits and payload-free records:
//! concrete built-in exporters (`tunnel-mcp-export`, `tunnel-acp-export`,
//! `tunnel-fs-provider`, `tunnel-fs-host`, `tunnel-cua-*`, `http_proxy`) live
//! in `tunnel-exit-node` and plug into these interfaces without widening the
//! core runtime's dependency graph.

mod observe;
pub use observe::{HttpExchangeSummary, HttpObservation, HttpObserver};

use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use http::{Request, Response};
use http_body_util::combinators::BoxBody;
use tokio::sync::{mpsc, oneshot};
use tunnel_http_bridge::{
    BridgeConfig, CarrierClosed, CarrierEvent, CarrierReader, CarrierWriter, ChannelBody,
    ExchangeReport, FrameReceiver, FrameSender, Profile, ResetDetail, ResetSignal,
    reset_reason_for, result_outcome,
};

/// A handler response body.
pub type HttpBody = BoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;
/// A handler's future.
pub type HttpHandlerFuture =
    Pin<Box<dyn Future<Output = Result<Response<HttpBody>, HttpHandlerError>> + Send>>;

/// A handler failure. It carries no message: the peer only ever learns a
/// sanitized code.
#[derive(Clone, Copy, Debug, Default, Eq, Hash, PartialEq)]
pub struct HttpHandlerError;

impl std::fmt::Display for HttpHandlerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("http handler failed")
    }
}

impl std::error::Error for HttpHandlerError {}

/// An in-process HTTP handler for one export.
pub trait HttpHandler: Send + Sync + 'static {
    fn call(&self, request: Request<ChannelBody>) -> HttpHandlerFuture;
}

impl<F> HttpHandler for F
where
    F: Fn(Request<ChannelBody>) -> HttpHandlerFuture + Send + Sync + 'static,
{
    fn call(&self, request: Request<ChannelBody>) -> HttpHandlerFuture {
        self(request)
    }
}

/// One registered export: its profile, bridge limits and handler.
#[derive(Clone)]
pub struct HttpExport {
    pub profile: Arc<Profile>,
    pub config: BridgeConfig,
    pub handler: Arc<dyn HttpHandler>,
}

impl std::fmt::Debug for HttpExport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpExport")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

/// Payload-free per-exchange mutation ledger statistics returned by a
/// bidirectional stream exporter (such as a filesystem provider).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamExchangeStats {
    /// Mutating requests refused before the host was touched (`not_started`).
    pub mutations_refused: u64,
    /// Mutating requests handed to the host.
    pub mutations_dispatched: u64,
    /// Dispatched mutations the host applied, whole or in part.
    pub mutations_applied: u64,
    /// Applied mutations whose reply reached the carrier.
    pub mutations_acknowledged: u64,
    /// Dispatched mutations the host reported changed nothing (`failed`).
    pub mutation_failed: u64,
    /// Mutations that applied part of what they were asked for (`partial`).
    pub mutation_partial: u64,
    /// Applied mutations whose outcome the consumer cannot learn (`unknown`).
    pub mutation_unknown: u64,
    /// Bytes the host acknowledged writing.
    pub bytes_written: u64,
}

/// How one bidirectional stream exchange ended. Payload-free.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamExchangeReport {
    /// The exporter's counters at the end of the session.
    pub stats: StreamExchangeStats,
    /// Closed diagnostic label for the session close code, if it ended with one.
    pub closed_code: Option<&'static str>,
    /// The session ended because the inbound byte stream violated framing rules.
    pub framing_violation: bool,
    /// The export root could not be opened at all.
    pub root_unavailable: bool,
    /// The grant named no capability this device serves.
    pub empty_grant: bool,
    /// The session was closed because it stayed idle for the idle timeout.
    pub idle_timeout: bool,
    /// The session was closed because a reply stalled waiting for carrier credit.
    pub reply_stalled: bool,
    /// A stalled session ended with a stream RESET rather than a close record.
    pub stall_reset: bool,
}

/// Session-total mutation ledger counters projected onto [`crate::ConnectionStatus`].
///
/// **Counters, and counters only.** Every field is a monotonic `u64` event
/// count, so no path, name, byte of content, or credential is representable.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamExportCounters {
    /// Stream exchanges that ran to completion on this device session.
    pub exchanges: u64,
    /// Mutating requests refused before the host was touched. `not_started`.
    pub mutations_refused: u64,
    /// Mutating requests handed to the host.
    pub mutations_dispatched: u64,
    /// Dispatched mutations the host applied, whole or in part.
    pub mutations_applied: u64,
    /// Applied mutations whose reply reached the carrier.
    pub mutations_acknowledged: u64,
    /// Dispatched mutations the host reported changed nothing. `failed`.
    pub mutation_failed: u64,
    /// Mutations that applied part of what they were asked for. `partial`.
    pub mutation_partial: u64,
    /// Applied mutations whose outcome the consumer cannot learn. `unknown`.
    pub mutation_unknown: u64,
    /// Bytes the host acknowledged writing.
    pub bytes_written: u64,
}

impl StreamExportCounters {
    /// Fold one completed exchange's statistics into this session total.
    pub fn absorb_stats(&mut self, stats: &StreamExchangeStats) {
        self.exchanges += 1;
        self.mutations_refused += stats.mutations_refused;
        self.mutations_dispatched += stats.mutations_dispatched;
        self.mutations_applied += stats.mutations_applied;
        self.mutations_acknowledged += stats.mutations_acknowledged;
        self.mutation_failed += stats.mutation_failed;
        self.mutation_partial += stats.mutation_partial;
        self.mutation_unknown += stats.mutation_unknown;
        self.bytes_written += stats.bytes_written;
    }
}

/// Bounded, payload-free status/counter projection owned by the M2 session
/// actor.
///
/// Replaces direct `fs_export` / `FsCounters` coupling inside `m2_runtime`:
/// each completed stream exchange hands its payload-free
/// [`StreamExchangeReport`] to [`Self::record_exchange`] at most once
/// (enforced by the actor's atomic completion claim), and the actor reads
/// [`Self::snapshot`] whenever it publishes [`crate::ConnectionStatus`].
pub trait StatusProjection: Send + std::fmt::Debug {
    /// Fold one completed stream exchange into the bounded projection.
    fn record_exchange(&mut self, report: &StreamExchangeReport);

    /// Read the current bounded counter snapshot for [`crate::ConnectionStatus`].
    fn snapshot(&self) -> StreamExportCounters;
}

/// Default status projection that folds each completed
/// [`StreamExchangeReport`] into [`StreamExportCounters`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DefaultStatusProjection {
    counters: StreamExportCounters,
}

impl DefaultStatusProjection {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            counters: StreamExportCounters {
                exchanges: 0,
                mutations_refused: 0,
                mutations_dispatched: 0,
                mutations_applied: 0,
                mutations_acknowledged: 0,
                mutation_failed: 0,
                mutation_partial: 0,
                mutation_unknown: 0,
                bytes_written: 0,
            },
        }
    }
}

impl StatusProjection for DefaultStatusProjection {
    fn record_exchange(&mut self, report: &StreamExchangeReport) {
        self.counters.absorb_stats(&report.stats);
    }

    fn snapshot(&self) -> StreamExportCounters {
        self.counters
    }
}

/// No-op status projection for custom devices that serve no stream exporters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct NoopStatusProjection;

impl StatusProjection for NoopStatusProjection {
    fn record_exchange(&mut self, _report: &StreamExchangeReport) {}

    fn snapshot(&self) -> StreamExportCounters {
        StreamExportCounters::default()
    }
}

/// Live authorization hook shared between the M2 session actor and a running
/// bidirectional stream exporter task.
///
/// Implementations must be lock-free (e.g., atomics): the actor invokes these
/// synchronously on its event loop and must never block on an exporter task.
pub trait StreamAuthorityHandle: Send + Sync + std::fmt::Debug {
    /// Record that the stream's authorization context is confirmed at
    /// `revision`, keeping its frozen capability grant unchanged.
    fn confirm(&self, revision: u64);

    /// Record that the stream's authorization context is stale, cancelled,
    /// expired, or revoked.
    fn invalidate(&self);
}

/// Boxed async runner for one raw bidirectional stream exchange.
pub type StreamExchangeRunner = Box<
    dyn FnOnce(
            FrameReceiver,
            FrameSender,
        ) -> Pin<Box<dyn Future<Output = StreamExchangeReport> + Send>>
        + Send,
>;

/// A prepared bidirectional stream exchange produced by [`StreamExporter::prepare`].
pub struct PreparedStreamExchange {
    /// Live authorization hook updated by the actor on every confirmation and
    /// invalidation.
    pub authority: Arc<dyn StreamAuthorityHandle>,
    /// Async exchange runner taking the bounded inbound and outbound frame
    /// channels and returning a payload-free report.
    pub run: StreamExchangeRunner,
}

/// A local exporter serving raw bidirectional logical streams (for example,
/// `fs_9p` filesystem sessions) without coupling `tunnel-exit-core` to any
/// concrete adapter or filesystem crate.
pub trait StreamExporter: Send + Sync + std::fmt::Debug {
    /// The protocol `OPEN.operation` name served by this exporter (for
    /// example, `"fs_9p"`).
    fn operation(&self) -> &str;

    /// Prepare one stream exchange from the authenticated `OPEN` request and
    /// initial grant revision.
    fn prepare(
        &self,
        open: &tunnel_protocol::Open,
        grant_revision: u64,
    ) -> Option<PreparedStreamExchange>;
}

/// Bounded handler registry interface owned by the M2 session actor.
///
/// The session actor owns the registry for the session's lifetime and drops it
/// when the session ends, keeping one deterministic teardown owner for child
/// processes and sessions even when read-only diagnostics handles survive.
pub trait ServiceRegistry: Send + Sync + std::fmt::Debug {
    /// Optional host instrumentation. Independent of diagnostics retention.
    fn http_observer(&self) -> Option<&HttpObserver> {
        None
    }

    /// Look up an `http-forward/1` export registered for `service_id`.
    fn http_export(&self, service_id: &str) -> Option<HttpExport>;

    /// Look up a raw bidirectional stream exporter registered for `service_id`
    /// and `operation`.
    fn stream_exporter(
        &self,
        service_id: &str,
        operation: &str,
    ) -> Option<Arc<dyn StreamExporter>> {
        let _ = (service_id, operation);
        None
    }

    /// Advisory, idempotent revocation hook (`PRINCIPAL_SESSIONS_END`): end
    /// every protocol session held on `service_id` for `binding`.
    fn end_principal_sessions(&self, service_id: &str, binding: &str) -> u64 {
        let _ = (service_id, binding);
        0
    }

    /// Shareable bounded device exchange diagnostics ring.
    fn diagnostics(&self) -> DeviceHttpDiagnostics;

    /// Destination for the next completed exchange. Custom registries
    /// retain their history by default. An owner that can rule out all
    /// readers may skip retaining records without affecting status or logs.
    fn exchange_diagnostics(&self) -> Option<DeviceHttpDiagnostics> {
        Some(self.diagnostics())
    }

    /// Can any HTTP exchange completing in this session have an observer?
    /// Return false only if `exchange_diagnostics` will always return
    /// `None`. The default preserves late subscriptions and custom registries.
    /// Failures, compression refusals and stream accounting are independent.
    fn may_record_http_exchanges(&self) -> bool {
        true
    }
}

/// Standalone handler registry for custom devices depending directly on
/// `tunnel-exit-core` without any built-in exporters.
///
/// Deliberately not `Clone`: the session actor takes ownership on connect and
/// drops it when the session ends.
#[derive(Debug, Default)]
pub struct ServiceHandlers {
    observer: Option<HttpObserver>,
    http: BTreeMap<String, HttpExport>,
    streams: BTreeMap<String, Arc<dyn StreamExporter>>,
    diagnostics: DeviceHttpDiagnostics,
}

impl ServiceHandlers {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Observe every HTTP exchange through this registry.
    #[must_use]
    pub fn with_http_observer(mut self, observer: HttpObserver) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Register an `http-forward/1` handler for `service_id`.
    #[must_use]
    pub fn with_http_export(mut self, service_id: impl Into<String>, export: HttpExport) -> Self {
        self.http.insert(service_id.into(), export);
        self
    }

    /// Register a raw bidirectional stream exporter for `service_id`.
    #[must_use]
    pub fn with_stream_exporter(
        mut self,
        service_id: impl Into<String>,
        exporter: Arc<dyn StreamExporter>,
    ) -> Self {
        self.streams.insert(service_id.into(), exporter);
        self
    }

    /// Whether an HTTP handler is registered for `service_id`.
    #[must_use]
    pub fn contains_http(&self, service_id: &str) -> bool {
        self.http.contains_key(service_id)
    }

    /// Shareable bounded device exchange diagnostics ring.
    #[must_use]
    pub fn diagnostics(&self) -> DeviceHttpDiagnostics {
        self.diagnostics.clone()
    }
}

impl ServiceRegistry for ServiceHandlers {
    fn http_observer(&self) -> Option<&HttpObserver> {
        self.observer.as_ref()
    }

    fn http_export(&self, service_id: &str) -> Option<HttpExport> {
        self.http.get(service_id).cloned()
    }

    fn stream_exporter(
        &self,
        service_id: &str,
        operation: &str,
    ) -> Option<Arc<dyn StreamExporter>> {
        self.streams
            .get(service_id)
            .filter(|exporter| exporter.operation() == operation)
            .cloned()
    }

    fn diagnostics(&self) -> DeviceHttpDiagnostics {
        self.diagnostics.clone()
    }
}

/// The most recent device exchange records retained.
pub const MAX_DEVICE_HTTP_RECORDS: usize = 64;

/// Payload-free queue high-water marks for one device-side exchange.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DeviceHttpExchangeRecord {
    pub stream_id: u64,
    pub service_id: String,
    /// Owner→device bytes buffered in the connector actor for the reader.
    pub receive_buffer_high_water: usize,
    /// The stream's advertised receive window.
    pub receive_window: u64,
    /// Device→owner bytes parked in the actor for send credit.
    pub parked_bytes_high_water: usize,
    /// Carrier→bridge request handoff.
    pub request_handoff_high_water: usize,
    /// Bridge→carrier response handoff.
    pub response_handoff_high_water: usize,
    /// The handler's request body queue.
    pub request_body_high_water: usize,
    pub report: Option<ExchangeReport>,
    /// The stream exchange's own payload-free report (for example, for an
    /// `fs_9p` stream).
    ///
    /// `None` for every HTTP exchange. A stream report also reaches the actor
    /// through its stream-owned completion slot; the two paths share a private
    /// accounting claim so retirement and late Done count it once. This
    /// diagnostic copy holds counters and closed labels only.
    pub fs: Option<Box<StreamExchangeReport>>,
    /// The device record log: request record headers the connector actor
    /// received in order (after sequence deduplication), BODY octets, and
    /// whether the ordered request FIN arrived. Payload-free.
    pub request_heads: u32,
    pub request_bodies: u64,
    pub request_ends: u32,
    pub request_body_bytes: u64,
    pub request_fin_received: bool,
    pub request_framing_invalid: bool,
    /// The owner sent a control `CANCEL` for this stream.
    pub cancel_received: bool,
    /// Whether this stream could carry compressed body records.
    pub body_zstd: StreamBodyZstd,
}

/// Whether an HTTP stream may carry compressed body records. Fixed at OPEN.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum StreamBodyZstd {
    /// The relay did not mark the stream.
    #[default]
    Off,
    /// The session selected the feature and the relay marked the stream.
    On,
    /// Marked, but the session never selected the feature.
    NotSelected,
    /// Marked with a version this exit does not know.
    UnknownMarker,
}

impl StreamBodyZstd {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
            Self::NotSelected => "marker_not_selected",
            Self::UnknownMarker => "marker_unknown",
        }
    }
}

/// Shared bounded device diagnostics.
///
/// Every clone writes to and samples the same ring. The session actor
/// serving these handlers is the only writer there is, but nothing here
/// depends on that.
#[derive(Clone, Debug)]
pub struct DeviceHttpDiagnostics {
    records: tokio::sync::watch::Sender<VecDeque<Arc<DeviceHttpExchangeRecord>>>,
}

impl Default for DeviceHttpDiagnostics {
    fn default() -> Self {
        Self {
            records: tokio::sync::watch::Sender::new(VecDeque::new()),
        }
    }
}

impl DeviceHttpDiagnostics {
    /// Append one record, dropping the oldest past the bound.
    ///
    /// The ring changes in place, by a pointer in and at most one out, and a
    /// reader copies pointers alone while it looks: neither holds the other
    /// up for a record's length. Rebuilding the ring for every call cost each
    /// call a clone of all the records before it.
    pub(crate) fn record(&self, record: DeviceHttpExchangeRecord) {
        let record = Arc::new(record);
        let mut dropped = None;
        // Nobody waits for a change: readers take snapshots.
        self.records.send_if_modified(|ring| {
            if ring.len() >= MAX_DEVICE_HTTP_RECORDS {
                dropped = ring.pop_front();
            }
            ring.push_back(record);
            false
        });
        drop(dropped);
    }

    #[must_use]
    pub fn snapshot(&self) -> Vec<DeviceHttpExchangeRecord> {
        let ring = self.records.borrow().clone();
        ring.iter().map(|record| (**record).clone()).collect()
    }
}

/// One ordered read from the connector actor.
#[derive(Debug)]
pub(crate) enum DeviceRead {
    Data(Vec<u8>),
    /// The last DATA, with the FIN that was already received behind it.
    Last(Vec<u8>),
    Fin,
    Reset(u16),
    Closed,
}

/// Requests an exchange task sends to the connector actor.
#[derive(Debug)]
pub(crate) enum HttpActorRequest {
    Read {
        stream_id: u64,
        reply: oneshot::Sender<DeviceRead>,
    },
    Write {
        stream_id: u64,
        data: Vec<u8>,
        /// FIN follows these bytes.
        fin: bool,
        reply: oneshot::Sender<bool>,
    },
    Finish {
        stream_id: u64,
        reply: oneshot::Sender<bool>,
    },
    Reset {
        stream_id: u64,
        reason: u16,
        outcome: &'static str,
        code: &'static str,
        execution: &'static str,
        reply: oneshot::Sender<bool>,
    },
    Done {
        record: DeviceHttpExchangeRecord,
        /// Stream retirement and late completion share one bounded accounting
        /// claim. This is private actor state, never public diagnostics.
        fs_accounted: Option<Arc<std::sync::atomic::AtomicBool>>,
    },
}

/// A sink for actor requests (the actor's bounded event channel).
pub(crate) trait ActorSink: Clone + Send + Sync + 'static {
    fn send(&self, request: HttpActorRequest) -> impl Future<Output = bool> + Send;

    /// Resolves once the actor's receiving end is gone: no request sent from
    /// now on, or still queued, will be answered.
    fn closed(&self) -> impl Future<Output = ()> + Send;
}

impl ActorSink for mpsc::Sender<HttpActorRequest> {
    fn send(&self, request: HttpActorRequest) -> impl Future<Output = bool> + Send {
        let sender = self.clone();
        async move { sender.send(request).await.is_ok() }
    }

    fn closed(&self) -> impl Future<Output = ()> + Send {
        let sender = self.clone();
        async move { sender.closed().await }
    }
}

/// Wait for the actor's reply to one request, or for the actor's receiver to
/// be gone, whichever comes first (task row M6-C162).
///
/// Dropping a tokio mpsc receiver drains its queue, but a `send` that
/// reserved its slot before the drop and stores its value after the drain
/// leaves the request -- and the reply sender inside it -- in the channel
/// until the last sender is dropped. The exchange task's own sink is such a
/// sender, so an unbounded wait could only end by aborting the task. A reply
/// sent before the receiver went away is still returned; `None` means none.
/// The closed signal is polled first so such a reply is taken by the
/// `try_recv` arm deterministically.
async fn actor_reply<S: ActorSink, T>(sink: &S, receiver: &mut oneshot::Receiver<T>) -> Option<T> {
    tokio::select! {
        biased;
        () = sink.closed() => receiver.try_recv().ok(),
        reply = &mut *receiver => reply.ok(),
    }
}

/// Writes the bridge's response direction to the connector actor.
pub(crate) struct DeviceWriter<S> {
    pub(crate) observation: Option<Arc<observe::Exchange>>,
    pub(crate) sink: S,
    pub(crate) stream_id: u64,
}

impl<S: ActorSink> DeviceWriter<S> {
    fn write(
        &self,
        data: Bytes,
        fin: bool,
    ) -> impl Future<Output = Result<(), CarrierClosed>> + Send + use<S> {
        let sink = self.sink.clone();
        let stream_id = self.stream_id;
        let observation = self.observation.clone();
        let bytes = data.len();
        async move {
            let (reply, mut receiver) = oneshot::channel();
            if !sink
                .send(HttpActorRequest::Write {
                    stream_id,
                    data: tunnel_http_bridge::carrier::into_payload(data),
                    fin,
                    reply,
                })
                .await
            {
                return Err(CarrierClosed);
            }
            match actor_reply(&sink, &mut receiver).await {
                Some(true) => {
                    if let Some(observation) = observation {
                        observation.response(bytes);
                    }
                    Ok(())
                }
                _ => Err(CarrierClosed),
            }
        }
    }
}

impl<S: ActorSink> CarrierWriter for DeviceWriter<S> {
    /// A small response is ready as a whole. Its head, body and END then
    /// take one turn of the actor and one frame. The handoff's credit bounds
    /// the total below the first window.
    fn ready_data_limit(&self) -> usize {
        tunnel_http_bridge::HANDOFF_CAPACITY
    }

    fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        self.write(data, false)
    }

    fn last(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        self.write(data, true)
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        let sink = self.sink.clone();
        let stream_id = self.stream_id;
        async move {
            let (reply, mut receiver) = oneshot::channel();
            if !sink
                .send(HttpActorRequest::Finish { stream_id, reply })
                .await
            {
                return Err(CarrierClosed);
            }
            match actor_reply(&sink, &mut receiver).await {
                Some(true) => Ok(()),
                _ => Err(CarrierClosed),
            }
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        let sink = self.sink.clone();
        let stream_id = self.stream_id;
        async move {
            let (reply, mut receiver) = oneshot::channel();
            if sink
                .send(HttpActorRequest::Reset {
                    stream_id,
                    reason: reset_reason_for(detail),
                    outcome: result_outcome(detail),
                    code: detail.code.as_str(),
                    execution: detail.execution.as_str(),
                    reply,
                })
                .await
            {
                let _ = actor_reply(&sink, &mut receiver).await;
            }
        }
    }
}

/// Reads the bridge's request direction from the connector actor.
/// Cancel-safe: an outstanding read survives a dropped `next` future.
pub(crate) struct DeviceReader<S> {
    pub(crate) observation: Option<Arc<observe::Exchange>>,
    pub(crate) sink: S,
    pub(crate) stream_id: u64,
    pub(crate) signal: ResetSignal,
    pub(crate) pending: Option<oneshot::Receiver<DeviceRead>>,
    /// The FIN came with the DATA returned before.
    pub(crate) fin: bool,
}

impl<S: ActorSink> CarrierReader for DeviceReader<S> {
    #[allow(clippy::manual_async_fn)]
    fn next(&mut self) -> impl Future<Output = CarrierEvent> + Send {
        async move {
            if std::mem::take(&mut self.fin) {
                return CarrierEvent::Fin;
            }
            loop {
                if self.pending.is_none() {
                    let (reply, receiver) = oneshot::channel();
                    if !self
                        .sink
                        .send(HttpActorRequest::Read {
                            stream_id: self.stream_id,
                            reply,
                        })
                        .await
                    {
                        return CarrierEvent::Closed;
                    }
                    self.pending = Some(receiver);
                }
                let Some(receiver) = self.pending.as_mut() else {
                    return CarrierEvent::Closed;
                };
                let read = actor_reply(&self.sink, receiver)
                    .await
                    .unwrap_or(DeviceRead::Closed);
                self.pending = None;
                if let Some(observation) = &self.observation
                    && let DeviceRead::Data(data) | DeviceRead::Last(data) = &read
                {
                    observation.request(data.len());
                }
                match read {
                    DeviceRead::Data(data) if data.is_empty() => {}
                    DeviceRead::Data(data) => return CarrierEvent::Data(Bytes::from(data)),
                    DeviceRead::Last(data) => {
                        self.fin = true;
                        return CarrierEvent::Data(Bytes::from(data));
                    }
                    DeviceRead::Fin => return CarrierEvent::Fin,
                    DeviceRead::Reset(reason) => {
                        return CarrierEvent::Reset(tunnel_http_bridge::detail_from_reason(reason));
                    }
                    DeviceRead::Closed => return CarrierEvent::Closed,
                }
            }
        }
    }

    fn reset_signal(&self) -> ResetSignal {
        self.signal.clone()
    }
}

#[cfg(test)]
mod stranded_reply_tests {
    //! Task row M6-C162: a request stranded behind an actor whose receiver
    //! is gone must end with the typed closed outcome, not wait forever.

    use std::future::Future;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::mpsc;
    use tunnel_http_bridge::{
        CarrierClosed, CarrierEvent, CarrierReader, CarrierWriter, reset_signal_pair,
    };

    use super::{ActorSink, DeviceReader, DeviceWriter, HttpActorRequest};

    /// A real bounded channel whose owner ends inside the send: the send
    /// reserves its slot, the owner drops its receiver (draining an empty
    /// queue), and only then is the request stored. This is the exact
    /// interleaving measured in M6-C158, made deterministic. The request, and
    /// the reply sender inside it, stays in the channel while this sink lives.
    #[derive(Clone)]
    struct StrandingSink {
        tx: mpsc::Sender<HttpActorRequest>,
        /// Tells the owner task, which holds the receiver, to end.
        end_owner: Arc<tokio::sync::Notify>,
    }

    impl StrandingSink {
        fn new() -> Self {
            let (tx, rx) = mpsc::channel(4);
            let end_owner = Arc::new(tokio::sync::Notify::new());
            let ended = Arc::clone(&end_owner);
            tokio::spawn(async move {
                ended.notified().await;
                drop(rx);
            });
            Self { tx, end_owner }
        }
    }

    impl ActorSink for StrandingSink {
        fn send(&self, request: HttpActorRequest) -> impl Future<Output = bool> + Send {
            let tx = self.tx.clone();
            let end_owner = Arc::clone(&self.end_owner);
            async move {
                let Ok(permit) = tx.reserve().await else {
                    return false;
                };
                end_owner.notify_one();
                tx.closed().await;
                permit.send(request);
                true
            }
        }

        fn closed(&self) -> impl Future<Output = ()> + Send {
            <mpsc::Sender<HttpActorRequest> as ActorSink>::closed(&self.tx)
        }
    }

    const BOUND: Duration = Duration::from_secs(2);

    /// A reply the actor sent before its receiver went away is still
    /// returned: the reply is sent, then the receiver dropped, then waited on.
    #[tokio::test]
    async fn a_reply_sent_before_the_actor_receiver_closed_is_still_returned() {
        let (sink, actor_rx) = mpsc::channel::<HttpActorRequest>(1);
        let (reply, mut receiver) = tokio::sync::oneshot::channel();
        reply.send(true).expect("receiver alive");
        drop(actor_rx);
        let outcome = tokio::time::timeout(BOUND, super::actor_reply(&sink, &mut receiver))
            .await
            .expect("the reply wait returns once the actor's receiver is gone");
        assert_eq!(outcome, Some(true));
    }

    #[tokio::test]
    async fn a_stranded_write_behind_an_exited_actor_reports_carrier_closed() {
        let mut writer = DeviceWriter {
            observation: None,
            sink: StrandingSink::new(),
            stream_id: 1,
        };
        let outcome = tokio::time::timeout(BOUND, writer.data(bytes::Bytes::from_static(b"x")))
            .await
            .expect(
                "a write stranded behind an exited actor waited for a reply it could never get",
            );
        assert_eq!(outcome, Err(CarrierClosed));
    }

    #[tokio::test]
    async fn a_stranded_finish_behind_an_exited_actor_reports_carrier_closed() {
        let mut writer = DeviceWriter {
            observation: None,
            sink: StrandingSink::new(),
            stream_id: 1,
        };
        let outcome = tokio::time::timeout(BOUND, writer.finish()).await.expect(
            "a finish stranded behind an exited actor waited for a reply it could never get",
        );
        assert_eq!(outcome, Err(CarrierClosed));
    }

    #[tokio::test]
    async fn a_stranded_reset_behind_an_exited_actor_returns() {
        let mut writer = DeviceWriter {
            observation: None,
            sink: StrandingSink::new(),
            stream_id: 1,
        };
        let detail =
            tunnel_http_bridge::detail_from_reason(tunnel_protocol::reset_reason::CANCELLED);
        tokio::time::timeout(BOUND, writer.reset(detail))
            .await
            .expect(
                "a reset stranded behind an exited actor waited for a reply it could never get",
            );
    }

    #[tokio::test]
    async fn a_stranded_read_behind_an_exited_actor_reports_closed() {
        let (_notifier, signal) = reset_signal_pair();
        let mut reader = DeviceReader {
            observation: None,
            sink: StrandingSink::new(),
            stream_id: 1,
            signal,
            pending: None,
            fin: false,
        };
        let event = tokio::time::timeout(BOUND, reader.next())
            .await
            .expect("a read stranded behind an exited actor waited for a reply it could never get");
        assert!(
            matches!(event, CarrierEvent::Closed),
            "a stranded read must report the carrier closed"
        );
    }
}
