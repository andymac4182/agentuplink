//! Owner re-validation of relayed `http-forward/1` records (review finding B
//! of implementation gate 3) and the fixture hold positions of gate 4.
//!
//! The owner's peer relay no longer trusts the ingress (or the device) to
//! have validated the record stream.  Each direction runs the codec's
//! directional reader against the owner's own copy of the export profile
//! *before* forwarding a chunk:
//!
//! * owner→device: [`OwnerRequestWriter`] wraps the actor writer and runs a
//!   [`RequestReader`], so an invalid head, record grammar or length never
//!   reaches the device; a head the owner rejects was never forwarded, so
//!   the owner reports `not_dispatched`;
//! * device→owner: [`OwnerResponseWriter`] wraps the peer-hop writer and runs
//!   a [`ResponseReader`] for the request method the owner validated.
//!
//! Only a HEAD payload (at most 16 KiB) is retained while it is incomplete;
//! BODY octets pass through as slices of the chunk being forwarded, never
//! collected.  On a failure the owner resets both directions with the same
//! sanitized detail: the device through the ordered actor RESET, the ingress
//! through the peer-hop RESET record.

use std::future::Future;
use std::sync::{Arc, OnceLock};

use bytes::Bytes;
use tokio::sync::watch;
use tunnel_http_bridge::{
    BodyZstdRefusal, CarrierClosed, CarrierWriter, Execution, FrameSender, ResetDetail,
    count_refused_record,
};
use tunnel_http_forward::{
    CodecError, HeaderRule, HttpErrorCode, Method, RECORD_HEADER_LEN, RecordHeader, RecordKind,
    RecordPosition, RecordTracker, RequestEvent, RequestPolicy, RequestReader, ResponseEvent,
    ResponsePolicy, ResponseReader,
};

use super::hold::{HttpRelayHoldPoint, HttpRelayInterposer};
use crate::http::exit_load::CallWatch;

/// The first owner-side validation failure of one relayed exchange.
#[derive(Debug, Default)]
pub(crate) struct OwnerVerdict {
    /// Set once: only the first failure is the verdict.
    detail: OnceLock<ResetDetail>,
    /// The direction and reason, if a compressed record was refused.
    refused_record: OnceLock<(&'static str, BodyZstdRefusal)>,
}

impl OwnerVerdict {
    /// Record the first failure; returns whether this call recorded it.
    fn set(&self, detail: ResetDetail) -> bool {
        self.detail.set(detail).is_ok()
    }

    pub(crate) fn get(&self) -> Option<ResetDetail> {
        self.detail.get().copied()
    }

    /// Count and keep the reader's error if it is a compressed record that
    /// broke its header rules, or that the stream did not agree to.
    fn note_reader_error(&self, direction: &'static str, error: CodecError) {
        if let Some(refusal) = count_refused_record(error) {
            // Only the first one is kept.
            let _ = self.refused_record.set((direction, refusal));
        }
    }

    pub(crate) fn refused_record(&self) -> Option<(&'static str, BodyZstdRefusal)> {
        self.refused_record.get().copied()
    }
}

/// Owner→device: validate, then forward to the actor stream.
pub(crate) struct OwnerRequestWriter<W> {
    inner: W,
    reader: RequestReader,
    method: watch::Sender<Option<Method>>,
    tracker: RecordTracker,
    hold: Option<Arc<dyn HttpRelayInterposer>>,
    verdict: Arc<OwnerVerdict>,
    /// The principal binding this owner derived from its **own** verified
    /// identifiers, when the selected profile carries one.  The ingress
    /// derives the same value, but the owner never trusts it: the digest is
    /// unkeyed over catalog identifiers, so an ingress holding one
    /// principal's token could otherwise compute another principal's binding
    /// and land its requests on that principal's session.
    binding: Option<(&'static str, String)>,
    /// The owner→ingress direction, reset with the owner's detail.
    other: FrameSender,
}

impl<W: CarrierWriter> OwnerRequestWriter<W> {
    pub(crate) fn new(
        inner: W,
        policy: RequestPolicy,
        method: watch::Sender<Option<Method>>,
        hold: Option<Arc<dyn HttpRelayInterposer>>,
        verdict: Arc<OwnerVerdict>,
        binding: Option<(&'static str, String)>,
        other: FrameSender,
    ) -> Self {
        Self {
            inner,
            reader: RequestReader::new(policy),
            method,
            tracker: RecordTracker::new(),
            hold,
            verdict,
            binding,
            other,
        }
    }

    /// Accept BODY_ZSTD records on this stream. They are checked against
    /// their header rules and the body limits, then forwarded unchanged.
    #[must_use]
    pub(crate) fn with_body_zstd(mut self, body_zstd: bool) -> Self {
        self.reader = self.reader.with_body_zstd(body_zstd);
        self
    }

    fn validate(&mut self, chunk: &[u8]) -> Result<(), CodecError> {
        let mut input = chunk;
        loop {
            match self.reader.read(&mut input)? {
                Some(RequestEvent::Head(head)) => {
                    // The codec has already reduced the head to the profile
                    // allowlist, so an absent binding here means the ingress
                    // sent none and a present one is a single value.  Both
                    // are compared against the owner's own derivation.
                    if let Some((name, expected)) = &self.binding {
                        // The codec compares header names
                        // ASCII-case-insensitively, so this must too: an
                        // uppercase spelling the allowlist admitted would
                        // otherwise read as absent here.
                        let presented = head
                            .headers
                            .iter()
                            .find(|field| field.name.eq_ignore_ascii_case(name))
                            .map(|field| field.value.as_str());
                        if presented != Some(expected.as_str()) {
                            return Err(CodecError::InvalidHeader(HeaderRule::NotAllowed));
                        }
                    }
                    self.method.send_replace(Some(head.method));
                }
                Some(_) => {}
                None => return Ok(()),
            }
        }
    }

    /// The prefix length to forward before holding this chunk, if an armed
    /// hold names the position this chunk starts at.
    fn hold_split(&self, chunk: &[u8]) -> Option<(usize, HttpRelayHoldPoint)> {
        let point = self.hold.as_ref()?.armed_point()?;
        let snapshot = self.tracker.snapshot();
        match point {
            HttpRelayHoldPoint::InsideBodyHeader { bytes }
                if snapshot.heads > 0
                    && snapshot.position == RecordPosition::Boundary
                    && chunk.first().is_some_and(|kind| is_body_code(*kind))
                    && chunk.len() > usize::from(bytes) =>
            {
                Some((usize::from(bytes), point))
            }
            HttpRelayHoldPoint::InsideBodyPayload
                if snapshot.position == RecordPosition::Boundary =>
            {
                coalesced_body_payload_split(chunk).map(|prefix_len| (prefix_len, point))
            }
            HttpRelayHoldPoint::InsideBodyPayload
                if matches!(
                    snapshot.position,
                    RecordPosition::Payload {
                        kind: RecordKind::Body | RecordKind::BodyZstd,
                        received: 0,
                        ..
                    }
                ) && chunk.len() >= 2 =>
            {
                Some((chunk.len() / 2, point))
            }
            _ => None,
        }
    }

    async fn admit(&mut self, chunk: Bytes) -> Result<(), CarrierClosed> {
        // Stage the small framing state instead of keeping a clone of the
        // payload while the actor tries to take ownership of its allocation.
        // A cancelled or refused write must leave the tracker untouched.
        let mut next = self.tracker.clone();
        next.observe(&chunk);
        self.inner.data(chunk).await?;
        self.tracker = next;
        Ok(())
    }

    async fn fail(&mut self, code: HttpErrorCode) {
        let execution = if self.tracker.snapshot().heads > 0 {
            Execution::Unknown
        } else {
            Execution::NotDispatched
        };
        let detail = ResetDetail { code, execution };
        if self.verdict.set(detail) {
            tracing::debug!(
                code = code.as_str(),
                execution = execution.as_str(),
                phase = "http_forward_owner_request_rejected"
            );
        }
        self.other.reset(detail);
        self.inner.reset(detail).await;
    }
}

/// Both kinds of body record. The hold positions treat them alike.
fn is_body_code(kind: u8) -> bool {
    kind == RecordKind::Body.code() || kind == RecordKind::BodyZstd.code()
}

/// Return a prefix that ends strictly inside the first BODY payload in a
/// coalesced carrier chunk.  The old bridge shape delivered the BODY header
/// and payload in separate chunks, which the tracker exposes as
/// `Payload { received: 0, .. }`.  The optimized bridge can deliver both in
/// one chunk, so derive the split from the actual bytes while still requiring
/// the declared payload to remain incomplete at the hold point.
fn coalesced_body_payload_split(chunk: &[u8]) -> Option<usize> {
    let bytes: [u8; RECORD_HEADER_LEN] = chunk.get(..RECORD_HEADER_LEN)?.try_into().ok()?;
    let header = RecordHeader::decode(bytes).ok()?;
    if !is_body_code(header.kind().code()) {
        return None;
    }
    let declared = usize::try_from(header.payload_len()).ok()?;
    if declared < 2 {
        return None;
    }
    let available = chunk.len().checked_sub(RECORD_HEADER_LEN)?.min(declared);
    if available == 0 {
        return None;
    }
    let payload_prefix = if available < declared {
        (available / 2).max(1)
    } else {
        declared / 2
    };
    if payload_prefix == 0 || payload_prefix >= declared {
        return None;
    }
    let prefix_len = RECORD_HEADER_LEN.checked_add(payload_prefix)?;
    (prefix_len <= chunk.len()).then_some(prefix_len)
}

#[allow(clippy::manual_async_fn)]
impl<W: CarrierWriter> CarrierWriter for OwnerRequestWriter<W> {
    fn hold_handoff_credit(&self) -> bool {
        // Keep the original handoff charge through both validation and
        // admission. Preserve the peer's chunk boundaries for validation.
        self.inner.hold_handoff_credit()
    }

    fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        async move {
            if let Err(error) = self.validate(&data) {
                self.verdict.note_reader_error("request", error);
                self.fail(error.code()).await;
                return Err(CarrierClosed);
            }
            let mut chunk = data;
            if let Some((prefix_len, point)) = self.hold_split(&chunk) {
                let prefix = chunk.split_to(prefix_len);
                self.admit(prefix).await?;
                if let Some(hold) = self.hold.clone() {
                    hold.hold_at(point).await;
                }
            }
            self.admit(chunk).await
        }
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        async move {
            if let Err(error) = self.reader.fin() {
                self.fail(error.code()).await;
                return Err(CarrierClosed);
            }
            if let Some(hold) = self.hold.clone()
                && self.tracker.snapshot().ends > 0
            {
                hold.hold_at(HttpRelayHoldPoint::BeforeRequestFin).await;
            }
            self.inner.finish().await
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        self.inner.reset(detail)
    }
}

/// Device→owner: validate, then forward to the peer hop.
pub(crate) struct OwnerResponseWriter<W> {
    inner: W,
    reader: Option<ResponseReader>,
    policy: ResponsePolicy,
    method: watch::Receiver<Option<Method>>,
    verdict: Arc<OwnerVerdict>,
    /// The owner→device direction, reset with the owner's detail.
    other: FrameSender,
    body_zstd: bool,
    /// Told of the first byte, and dropped with the exchange.
    watch: Option<Arc<CallWatch>>,
}

impl<W: CarrierWriter> OwnerResponseWriter<W> {
    pub(crate) fn new(
        inner: W,
        policy: ResponsePolicy,
        method: watch::Receiver<Option<Method>>,
        verdict: Arc<OwnerVerdict>,
        other: FrameSender,
    ) -> Self {
        Self {
            inner,
            reader: None,
            policy,
            method,
            verdict,
            other,
            body_zstd: false,
            watch: None,
        }
    }

    /// Count this call among those of its exit.
    #[must_use]
    pub(crate) fn with_watch(mut self, watch: Option<Arc<CallWatch>>) -> Self {
        self.watch = watch;
        self
    }

    /// As [`OwnerRequestWriter::with_body_zstd`], for the response.
    #[must_use]
    pub(crate) fn with_body_zstd(mut self, body_zstd: bool) -> Self {
        self.body_zstd = body_zstd;
        self
    }

    fn validate(&mut self, chunk: &[u8]) -> Result<(), HttpErrorCode> {
        if self.reader.is_none() {
            // A response can only answer a request head the owner validated.
            let method = (*self.method.borrow()).ok_or(HttpErrorCode::BadRecord)?;
            self.reader = Some(
                ResponseReader::new(self.policy.clone(), method).with_body_zstd(self.body_zstd),
            );
        }
        let Some(reader) = self.reader.as_mut() else {
            return Err(HttpErrorCode::BadRecord);
        };
        let mut input = chunk;
        loop {
            match reader.read(&mut input) {
                Ok(Some(ResponseEvent::Head(head))) => {
                    if let Some(watch) = &self.watch {
                        let connects = *self.method.borrow() == Some(Method::Connect);
                        if connects && super::missed(head.status) {
                            watch.answered_of_target();
                        } else {
                            watch.answered(super::failed(head.status));
                        }
                    }
                }
                Ok(Some(_)) => {}
                Ok(None) => return Ok(()),
                Err(error) => {
                    self.verdict.note_reader_error("response", error);
                    return Err(error.code());
                }
            }
        }
    }

    async fn fail(&mut self, code: HttpErrorCode) {
        // Counts only when no head came first.
        if let Some(watch) = &self.watch {
            watch.answered(true);
        }
        let detail = ResetDetail {
            code,
            execution: Execution::Unknown,
        };
        if self.verdict.set(detail) {
            tracing::debug!(
                code = code.as_str(),
                phase = "http_forward_owner_response_rejected"
            );
        }
        self.other.reset(detail);
        self.inner.reset(detail).await;
    }
}

#[allow(clippy::manual_async_fn)]
impl<W: CarrierWriter> CarrierWriter for OwnerResponseWriter<W> {
    fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        async move {
            if let Err(code) = self.validate(&data) {
                self.fail(code).await;
                return Err(CarrierClosed);
            }
            self.inner.data(data).await
        }
    }

    fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
        async move {
            let result = match self.reader.as_mut() {
                Some(reader) => reader.fin().map_err(|error| error.code()),
                None => Err(HttpErrorCode::BadRecord),
            };
            if let Err(code) = result {
                self.fail(code).await;
                return Err(CarrierClosed);
            }
            self.inner.finish().await
        }
    }

    fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
        // The exit was lost or took too long. Any other end before a head is
        // the caller's doing.
        if let Some(watch) = &self.watch
            && matches!(
                detail.code,
                HttpErrorCode::StreamInterrupted | HttpErrorCode::DeadlineExceeded
            )
        {
            watch.answered(true);
        }
        self.inner.reset(detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_http_bridge::{Frame, channel};
    use tunnel_http_forward::{
        END_RECORD, HeaderField, HttpVersion, Occurrence, RequestHead, ResponseHead, encode_body,
        encode_record, encode_request_head, encode_response_head,
    };

    /// What a [`Recorder`] saw, in order.
    enum Recorded {
        Data(Bytes),
        Fin,
        Reset(ResetDetail),
    }

    /// A carrier writer that records what reached it.  Every clone reports to
    /// the one handle the test kept, which drains the reports on each read.
    struct Recorder {
        reports: tokio::sync::mpsc::UnboundedSender<Recorded>,
        drain: Option<tokio::sync::mpsc::UnboundedReceiver<Recorded>>,
        events: Vec<String>,
        bytes: Vec<u8>,
    }

    impl Default for Recorder {
        fn default() -> Self {
            let (reports, drain) = tokio::sync::mpsc::unbounded_channel();
            Self {
                reports,
                drain: Some(drain),
                events: Vec::new(),
                bytes: Vec::new(),
            }
        }
    }

    impl Clone for Recorder {
        /// A writing clone: it reports to the original and reads nothing.
        fn clone(&self) -> Self {
            Self {
                reports: self.reports.clone(),
                drain: None,
                events: Vec::new(),
                bytes: Vec::new(),
            }
        }
    }

    impl Recorder {
        fn drain(&mut self) {
            let drain = self
                .drain
                .as_mut()
                .expect("read from the original recorder");
            while let Ok(recorded) = drain.try_recv() {
                match recorded {
                    Recorded::Data(data) => {
                        self.events.push(format!("data:{}", data.len()));
                        self.bytes.extend_from_slice(&data);
                    }
                    Recorded::Fin => self.events.push("fin".into()),
                    Recorded::Reset(detail) => self.events.push(format!(
                        "reset:{}:{}",
                        detail.code.as_str(),
                        detail.execution.as_str()
                    )),
                }
            }
        }
        fn events(&mut self) -> Vec<String> {
            self.drain();
            self.events.clone()
        }
        fn bytes(&mut self) -> Vec<u8> {
            self.drain();
            self.bytes.clone()
        }
    }

    impl CarrierWriter for Recorder {
        fn data(&mut self, data: Bytes) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
            let _ = self.reports.send(Recorded::Data(data));
            async { Ok(()) }
        }
        fn finish(&mut self) -> impl Future<Output = Result<(), CarrierClosed>> + Send {
            let _ = self.reports.send(Recorded::Fin);
            async { Ok(()) }
        }
        fn reset(&mut self, detail: ResetDetail) -> impl Future<Output = ()> + Send {
            let _ = self.reports.send(Recorded::Reset(detail));
            async {}
        }
    }

    fn policies() -> (RequestPolicy, ResponsePolicy) {
        let mut request = RequestPolicy::new(1 << 20).unwrap();
        request.allow_route(Method::Post, "/echo").unwrap();
        request.allow_http_version(HttpVersion::Http11);
        request
            .headers
            .allow("content-type", Occurrence::Singleton)
            .unwrap();
        let mut response = ResponsePolicy::new(1 << 20).unwrap();
        response
            .headers
            .allow("content-type", Occurrence::Singleton)
            .unwrap();
        (request, response)
    }

    fn valid_head(policy: &RequestPolicy) -> Vec<u8> {
        let head = RequestHead {
            method: Method::Post,
            path: "/echo".into(),
            query: String::new(),
            http_version: HttpVersion::Http11,
            headers: vec![HeaderField::new("content-type", "text/plain")],
            body_length: None,
        };
        let mut out = Vec::new();
        encode_request_head(&head, policy, &mut out).unwrap();
        out
    }

    struct RefusingWriter {
        stall: bool,
    }

    impl CarrierWriter for RefusingWriter {
        fn hold_handoff_credit(&self) -> bool {
            true
        }

        async fn data(&mut self, data: Bytes) -> Result<(), CarrierClosed> {
            assert!(
                data.is_unique(),
                "the validator must release the original allocation"
            );
            if self.stall {
                std::future::pending::<()>().await;
            }
            Err(CarrierClosed)
        }

        async fn finish(&mut self) -> Result<(), CarrierClosed> {
            unreachable!("admission has not succeeded")
        }

        async fn reset(&mut self, _: ResetDetail) {}
    }

    fn refusing_request(stall: bool) -> (OwnerRequestWriter<RefusingWriter>, Bytes) {
        let (policy, _) = policies();
        let head = Bytes::from(valid_head(&policy));
        let writer = OwnerRequestWriter::new(
            RefusingWriter { stall },
            policy,
            watch::channel(None).0,
            None,
            Arc::new(OwnerVerdict::default()),
            None,
            channel(1024).0,
        );
        (writer, head)
    }

    #[tokio::test]
    async fn refused_or_cancelled_data_does_not_commit_a_head_to_the_tracker() {
        for stall in [false, true] {
            let (mut writer, head) = refusing_request(stall);
            let before = writer.tracker.snapshot();
            if stall {
                assert!(futures_util::poll!(Box::pin(writer.data(head))).is_pending());
            } else {
                assert_eq!(writer.data(head).await, Err(CarrierClosed));
            }
            assert_eq!(writer.tracker.snapshot(), before);
        }
    }

    #[tokio::test]
    async fn peer_owner_holds_handoff_permits_until_a_blocked_write_is_cancelled() {
        use tunnel_http_bridge::{OutboundEnd, pump_outbound};

        let (inner, head) = refusing_request(true);
        let length = head.len();
        let writer = super::super::FinObserved {
            inner,
            finished: watch::channel(false).0,
        };
        let (tx, rx, stats) = channel(length);
        tx.send_data(head).await.unwrap();
        let pump = pump_outbound(rx, writer);
        tokio::pin!(pump);
        assert!(futures_util::poll!(pump.as_mut()).is_pending());
        assert_eq!(stats.queued(), length);
        assert_eq!(tx.available_credit(), 0);
        let detail = ResetDetail {
            code: HttpErrorCode::Cancelled,
            execution: Execution::Unknown,
        };
        assert!(tx.reset(detail));
        assert_eq!(pump.await, OutboundEnd::Reset(detail));
        assert_eq!(stats.queued(), 0);
        assert_eq!(tx.available_credit(), length);
    }

    /// A head that the codec's JSON would carry from a compromised peer:
    /// syntactically valid, but naming a forbidden internal header.
    fn forged_head() -> Vec<u8> {
        let json = br#"{"method":"POST","path":"/echo","query":"","http_version":"1.1","headers":[["x-agent-tunnel-owner","relay-a"]],"body_length":null}"#;
        let mut out = Vec::new();
        encode_record(RecordKind::RequestHead, json, &mut out).unwrap();
        out
    }

    #[tokio::test]
    async fn a_forged_head_injected_past_ingress_never_reaches_the_device() {
        let (request_policy, _) = policies();
        let mut actor = Recorder::default();
        let (method_tx, _method_rx) = watch::channel(None);
        let verdict = Arc::new(OwnerVerdict::default());
        let (to_ingress, mut from_owner, _) = channel(1 << 16);
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            request_policy,
            method_tx,
            None,
            Arc::clone(&verdict),
            None,
            to_ingress,
        );
        let result = writer.data(Bytes::from(forged_head())).await;
        assert_eq!(result, Err(CarrierClosed));
        // Nothing was forwarded; the actor stream is reset instead.
        assert!(actor.bytes().is_empty());
        assert_eq!(
            actor.events(),
            vec!["reset:HTTP_INVALID_HEAD:not_dispatched".to_owned()]
        );
        assert_eq!(
            verdict.get(),
            Some(ResetDetail {
                code: HttpErrorCode::InvalidHead,
                execution: Execution::NotDispatched
            })
        );
        // The ingress learns the same detail.
        assert_eq!(
            from_owner.recv().await,
            Some(Frame::Reset(ResetDetail {
                code: HttpErrorCode::InvalidHead,
                execution: Execution::NotDispatched
            }))
        );
    }

    /// M3-04.  The owner derives the principal binding from the identifiers
    /// it authorized for itself, so a relayed head carrying another
    /// principal's binding — which an ingress holding one principal's token
    /// could compute, because the digest is unkeyed over catalog identifiers
    /// — never reaches the device, and neither does one carrying none.
    #[tokio::test]
    async fn the_owner_verifies_the_principal_binding_it_derived_itself() {
        let name = tunnel_mcp::headers::TUNNEL_PRINCIPAL_BINDING;
        let binding_policy = || {
            let mut policy = RequestPolicy::new(1 << 20).unwrap();
            policy.allow_route(Method::Post, "/mcp").unwrap();
            policy.allow_http_version(HttpVersion::Http11);
            policy.headers.allow(name, Occurrence::Singleton).unwrap();
            policy
        };
        let head = |value: Option<&str>| {
            let policy = binding_policy();
            let head = RequestHead {
                method: Method::Post,
                path: "/mcp".into(),
                query: String::new(),
                http_version: HttpVersion::Http11,
                headers: value
                    .map(|value| vec![HeaderField::new(name, value)])
                    .unwrap_or_default(),
                body_length: None,
            };
            let mut out = Vec::new();
            encode_request_head(&head, &policy, &mut out).unwrap();
            out
        };
        let owned = "7f2c9a1b4d6e8f0a1b2c3d4e5f60718a";
        let forged = "0a1b2c3d4e5f60718a7f2c9a1b4d6e8f";
        // Another principal's binding, and no binding at all, are both
        // refused before a byte is forwarded.
        for value in [Some(forged), None] {
            let mut actor = Recorder::default();
            let (to_ingress, _rx, _) = channel(1 << 16);
            let verdict = Arc::new(OwnerVerdict::default());
            let mut writer = OwnerRequestWriter::new(
                actor.clone(),
                binding_policy(),
                watch::channel(None).0,
                None,
                Arc::clone(&verdict),
                Some((name, owned.to_owned())),
                to_ingress,
            );
            assert_eq!(
                writer.data(Bytes::from(head(value))).await,
                Err(CarrierClosed),
                "{value:?}"
            );
            assert!(actor.bytes().is_empty(), "{value:?}");
            assert_eq!(
                verdict.get(),
                Some(ResetDetail {
                    code: HttpErrorCode::InvalidHead,
                    execution: Execution::NotDispatched
                }),
                "{value:?}"
            );
        }
        // A name in any other ASCII case cannot reach the comparison at all:
        // `http-forward/1` header names are lowercase
        // (`validate_header_name` / `is_tchar_lower`), so the codec refuses
        // the head outright.  The comparison below is nevertheless
        // case-insensitive, so it can never read a differently-spelled name
        // as an absent one if that rule ever changes.
        let upper_head = {
            let json = format!(
                r#"{{"method":"POST","path":"/mcp","query":"","http_version":"1.1","headers":[["{}","{owned}"]],"body_length":null}}"#,
                name.to_ascii_uppercase()
            );
            let mut out = Vec::new();
            encode_record(RecordKind::RequestHead, json.as_bytes(), &mut out).unwrap();
            out
        };
        let mut actor = Recorder::default();
        let (to_ingress, _rx, _) = channel(1 << 16);
        let verdict = Arc::new(OwnerVerdict::default());
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            binding_policy(),
            watch::channel(None).0,
            None,
            Arc::clone(&verdict),
            Some((name, owned.to_owned())),
            to_ingress,
        );
        assert_eq!(
            writer.data(Bytes::from(upper_head)).await,
            Err(CarrierClosed)
        );
        assert!(actor.bytes().is_empty());
        assert_eq!(
            verdict.get(),
            Some(ResetDetail {
                code: HttpErrorCode::InvalidHead,
                execution: Execution::NotDispatched
            })
        );

        // The owner's own value passes, so the rule is not vacuous.
        let mut actor = Recorder::default();
        let (to_ingress, _rx, _) = channel(1 << 16);
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            binding_policy(),
            watch::channel(None).0,
            None,
            Arc::new(OwnerVerdict::default()),
            Some((name, owned.to_owned())),
            to_ingress,
        );
        assert_eq!(writer.data(Bytes::from(head(Some(owned)))).await, Ok(()));
        assert!(!actor.bytes().is_empty());
        // A profile without the header carries no binding to check, and a
        // head that names it is refused by the allowlist anyway.
        let (request_policy, _) = policies();
        let mut actor = Recorder::default();
        let (to_ingress, _rx, _) = channel(1 << 16);
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            request_policy.clone(),
            watch::channel(None).0,
            None,
            Arc::new(OwnerVerdict::default()),
            None,
            to_ingress,
        );
        assert_eq!(
            writer.data(Bytes::from(valid_head(&request_policy))).await,
            Ok(())
        );
        assert!(!actor.bytes().is_empty());
    }

    #[tokio::test]
    async fn grammar_and_fin_violations_are_rejected_at_the_owner() {
        let (request_policy, _) = policies();
        // BODY before HEAD.
        let mut actor = Recorder::default();
        let (to_ingress, _rx, _) = channel(1 << 16);
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            request_policy.clone(),
            watch::channel(None).0,
            None,
            Arc::new(OwnerVerdict::default()),
            None,
            to_ingress,
        );
        let mut body = Vec::new();
        encode_body(b"synthetic", &mut body);
        assert_eq!(writer.data(Bytes::from(body)).await, Err(CarrierClosed));
        assert!(actor.bytes().is_empty());
        // FIN before END, after a forwarded head: execution is unknown.
        let mut actor = Recorder::default();
        let (to_ingress, _rx, _) = channel(1 << 16);
        let verdict = Arc::new(OwnerVerdict::default());
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            request_policy.clone(),
            watch::channel(None).0,
            None,
            Arc::clone(&verdict),
            None,
            to_ingress,
        );
        assert!(
            writer
                .data(Bytes::from(valid_head(&request_policy)))
                .await
                .is_ok()
        );
        assert_eq!(writer.finish().await, Err(CarrierClosed));
        assert_eq!(
            verdict.get().map(|detail| detail.execution),
            Some(Execution::Unknown)
        );
        assert!(!actor.events().contains(&"fin".to_owned()));
    }

    #[tokio::test]
    async fn valid_records_pass_through_byte_for_byte_and_unbuffered() {
        let (request_policy, response_policy) = policies();
        let mut actor = Recorder::default();
        let (method_tx, method_rx) = watch::channel(None);
        let (to_ingress, _rx, _) = channel(1 << 16);
        let verdict = Arc::new(OwnerVerdict::default());
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            request_policy.clone(),
            method_tx,
            None,
            Arc::clone(&verdict),
            None,
            to_ingress,
        );
        let mut stream = valid_head(&request_policy);
        encode_body(&[3u8; 1000], &mut stream);
        stream.extend_from_slice(&END_RECORD);
        // Arbitrary splits, including inside headers.
        for piece in stream.chunks(7) {
            writer.data(Bytes::copy_from_slice(piece)).await.unwrap();
        }
        writer.finish().await.unwrap();
        assert_eq!(actor.bytes(), stream);
        assert!(verdict.get().is_none());

        // The response is validated against the method the owner saw.
        let mut hop = Recorder::default();
        let (to_device, _rx, _) = channel(1 << 16);
        let mut response = OwnerResponseWriter::new(
            hop.clone(),
            response_policy.clone(),
            method_rx,
            Arc::clone(&verdict),
            to_device,
        );
        let head = ResponseHead {
            status: 200,
            headers: vec![HeaderField::new("content-type", "text/plain")],
            body_length: Some(3),
        };
        let mut bytes = Vec::new();
        encode_response_head(&head, &response_policy, Method::Post, &mut bytes).unwrap();
        encode_body(b"abc", &mut bytes);
        bytes.extend_from_slice(&END_RECORD);
        response.data(Bytes::from(bytes.clone())).await.unwrap();
        response.finish().await.unwrap();
        assert_eq!(hop.bytes(), bytes);
    }

    /// A target that is not there is no fault of the exit.  One that has no
    /// room left is not to get the next connection either.
    #[tokio::test]
    async fn a_target_that_cannot_be_reached_does_not_count_against_the_exit() {
        let (_, policy) = policies();
        for (method, status, failed, timed) in [
            // Nor does it say how quick the exit is.
            (Method::Connect, 502, false, false),
            (Method::Connect, 504, false, false),
            (Method::Connect, 503, true, false),
            (Method::Connect, 200, false, true),
            (Method::Get, 502, true, false),
        ] {
            let head = ResponseHead {
                status,
                headers: vec![],
                body_length: None,
            };
            let mut bytes = Vec::new();
            encode_response_head(&head, &policy, method, &mut bytes).unwrap();
            let watch = CallWatch::alone();
            let (to_device, _rx, _) = channel(1 << 16);
            let mut response = OwnerResponseWriter::new(
                Recorder::default(),
                policy.clone(),
                watch::channel(Some(method)).1,
                Arc::new(OwnerVerdict::default()),
                to_device,
            )
            .with_watch(Some(Arc::clone(&watch)));
            response.data(Bytes::from(bytes)).await.unwrap();
            assert_eq!(
                watch.counted_as_failed(),
                Some(failed),
                "{method:?} {status}"
            );
            assert_eq!(watch.has_timed(), timed, "{method:?} {status}");
        }
    }

    /// What the owner learns of its exit from a forwarded call, as from one
    /// that entered here: the status counts, and not that some bytes came.
    #[tokio::test]
    async fn a_forwarded_answer_counts_by_its_status_once_its_head_is_whole() {
        let (_, policy) = policies();
        let writer = || {
            let watch = CallWatch::alone();
            let (to_device, rx, _) = channel(1 << 16);
            let writer = OwnerResponseWriter::new(
                Recorder::default(),
                policy.clone(),
                watch::channel(Some(Method::Post)).1,
                Arc::new(OwnerVerdict::default()),
                to_device,
            )
            .with_watch(Some(Arc::clone(&watch)));
            (writer, watch, rx)
        };
        for (status, failed) in [
            (200, false),
            (404, false),
            (429, true),
            (500, true),
            (503, true),
        ] {
            let head = ResponseHead {
                status,
                headers: vec![],
                body_length: Some(3),
            };
            let mut bytes = Vec::new();
            encode_response_head(&head, &policy, Method::Post, &mut bytes).unwrap();
            let (last, first) = bytes.split_last().unwrap();
            let (mut response, watch, _rx) = writer();
            for byte in first {
                response
                    .data(Bytes::copy_from_slice(&[*byte]))
                    .await
                    .unwrap();
                assert_eq!(watch.counted_as_failed(), None, "{status}");
            }
            response
                .data(Bytes::copy_from_slice(&[*last]))
                .await
                .unwrap();
            assert_eq!(watch.counted_as_failed(), Some(failed), "{status}");
            // A body that breaks off later changes nothing.
            let mut body = Vec::new();
            encode_body(b"too long", &mut body);
            assert!(response.data(Bytes::from(body)).await.is_err());
            assert_eq!(watch.counted_as_failed(), Some(failed), "{status}");
        }
        let (mut response, watch, _rx) = writer();
        assert!(response.data(Bytes::from(vec![0xff; 64])).await.is_err());
        assert_eq!(watch.counted_as_failed(), Some(true), "a broken head");
        for (code, counts) in [
            (HttpErrorCode::StreamInterrupted, Some(true)),
            (HttpErrorCode::DeadlineExceeded, Some(true)),
            // The caller left, or sent something that is not allowed.
            (HttpErrorCode::Cancelled, None),
            (HttpErrorCode::BadRecord, None),
        ] {
            let (mut response, watch, _rx) = writer();
            let execution = Execution::Unknown;
            response.reset(ResetDetail { code, execution }).await;
            assert_eq!(watch.counted_as_failed(), counts, "{code:?}");
        }
    }

    #[tokio::test]
    async fn a_response_length_violation_resets_both_directions_at_the_owner() {
        let (_, response_policy) = policies();
        let mut hop = Recorder::default();
        let (to_device, mut device_rx, _) = channel(1 << 16);
        let verdict = Arc::new(OwnerVerdict::default());
        let mut response = OwnerResponseWriter::new(
            hop.clone(),
            response_policy.clone(),
            watch::channel(Some(Method::Post)).1,
            Arc::clone(&verdict),
            to_device,
        );
        let head = ResponseHead {
            status: 200,
            headers: vec![],
            body_length: Some(2),
        };
        let mut bytes = Vec::new();
        encode_response_head(&head, &response_policy, Method::Post, &mut bytes).unwrap();
        encode_body(b"toolong", &mut bytes);
        assert_eq!(response.data(Bytes::from(bytes)).await, Err(CarrierClosed));
        assert!(
            hop.bytes().is_empty(),
            "nothing invalid reaches the ingress"
        );
        assert_eq!(
            hop.events(),
            vec!["reset:HTTP_LENGTH_MISMATCH:unknown".to_owned()]
        );
        assert!(matches!(device_rx.recv().await, Some(Frame::Reset(_))));
        // A response before any validated request head is a bad record.
        let mut hop = Recorder::default();
        let (to_device, _rx, _) = channel(1 << 16);
        let mut early = OwnerResponseWriter::new(
            hop.clone(),
            response_policy,
            watch::channel(None).1,
            Arc::new(OwnerVerdict::default()),
            to_device,
        );
        assert_eq!(
            early.data(Bytes::from_static(&END_RECORD)).await,
            Err(CarrierClosed)
        );
        assert_eq!(
            hop.events(),
            vec!["reset:HTTP_BAD_RECORD:unknown".to_owned()]
        );
    }

    /// A minimal interposer for this unit test.  The gate's one-shot hold
    /// with its self-release ceiling lives in `tunnel-test-harness`.
    ///
    /// Its whole state is one word: idle, held, or armed at one point.  Every
    /// change is a single compare-and-swap of that word.
    #[derive(Default)]
    struct TestHold {
        state: std::sync::atomic::AtomicU32,
        reached: tokio::sync::Notify,
        release: tokio::sync::Notify,
    }

    const HOLD_IDLE: u32 = 0;
    const HOLD_HELD: u32 = 1;

    /// The word for "armed at `point`"; never `HOLD_IDLE` or `HOLD_HELD`.
    fn armed_word(point: HttpRelayHoldPoint) -> u32 {
        match point {
            HttpRelayHoldPoint::InsideBodyPayload => 2,
            HttpRelayHoldPoint::BeforeRequestFin => 3,
            HttpRelayHoldPoint::InsideBodyHeader { bytes } => 0x100 | u32::from(bytes),
        }
    }

    fn armed_point_of(word: u32) -> Option<HttpRelayHoldPoint> {
        match word {
            2 => Some(HttpRelayHoldPoint::InsideBodyPayload),
            3 => Some(HttpRelayHoldPoint::BeforeRequestFin),
            word if word & 0x100 != 0 => Some(HttpRelayHoldPoint::InsideBodyHeader {
                bytes: (word & 0xff) as u8,
            }),
            _ => None,
        }
    }

    impl TestHold {
        fn arm(&self, point: HttpRelayHoldPoint) -> bool {
            use std::sync::atomic::Ordering;
            self.state
                .compare_exchange(
                    HOLD_IDLE,
                    armed_word(point),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        }

        async fn reached(&self) {
            loop {
                let notified = self.reached.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.state.load(std::sync::atomic::Ordering::Acquire) == HOLD_HELD {
                    return;
                }
                notified.await;
            }
        }

        fn release(&self) {
            use std::sync::atomic::Ordering;
            // Only a held interposer is released; an armed point stays armed.
            let _ = self.state.compare_exchange(
                HOLD_HELD,
                HOLD_IDLE,
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            self.release.notify_waiters();
        }
    }

    impl HttpRelayInterposer for TestHold {
        fn armed_point(&self) -> Option<HttpRelayHoldPoint> {
            armed_point_of(self.state.load(std::sync::atomic::Ordering::Acquire))
        }

        fn hold_at(
            &self,
            point: HttpRelayHoldPoint,
        ) -> std::pin::Pin<Box<dyn Future<Output = ()> + Send + '_>> {
            Box::pin(async move {
                use std::sync::atomic::Ordering;
                let released = self.release.notified();
                tokio::pin!(released);
                released.as_mut().enable();
                if self
                    .state
                    .compare_exchange(
                        armed_word(point),
                        HOLD_HELD,
                        Ordering::AcqRel,
                        Ordering::Acquire,
                    )
                    .is_err()
                {
                    return;
                }
                self.reached.notify_waiters();
                released.await;
            })
        }
    }

    /// A BODY_ZSTD record as an ingress sends it, except that the payload is
    /// not a zstd frame: the owner checks the header and nothing else.
    fn zstd_record(raw: usize, payload: usize) -> Vec<u8> {
        let mut out = RecordHeader::new_body_zstd(raw, payload)
            .expect("valid lengths")
            .encode()
            .to_vec();
        out.resize(RECORD_HEADER_LEN + payload, 0xa5);
        out
    }

    fn request_head(policy: &RequestPolicy, body_length: Option<u64>) -> Vec<u8> {
        let head = RequestHead {
            method: Method::Post,
            path: "/echo".into(),
            query: String::new(),
            http_version: HttpVersion::Http11,
            headers: vec![],
            body_length,
        };
        let mut out = Vec::new();
        encode_request_head(&head, policy, &mut out).unwrap();
        out
    }

    fn response_head(policy: &ResponsePolicy, body_length: Option<u64>) -> Vec<u8> {
        let head = ResponseHead {
            status: 200,
            headers: vec![],
            body_length,
        };
        let mut out = Vec::new();
        encode_response_head(&head, policy, Method::Post, &mut out).unwrap();
        out
    }

    /// Relay `wire` in `chunk`-byte pieces, then FIN, and return the bytes
    /// and events the far side saw and the owner's verdict.
    async fn relay(
        response: bool,
        body_zstd: bool,
        wire: &[u8],
        chunk: usize,
    ) -> (Vec<u8>, Vec<String>, Option<ResetDetail>) {
        async fn drive<W: CarrierWriter>(mut writer: W, wire: &[u8], chunk: usize) {
            for piece in wire.chunks(chunk) {
                if writer.data(Bytes::copy_from_slice(piece)).await.is_err() {
                    return;
                }
            }
            let _ = writer.finish().await;
        }
        let (request_policy, response_policy) = policies();
        let mut far = Recorder::default();
        let verdict = Arc::new(OwnerVerdict::default());
        let (other, _other_rx, _) = channel(1 << 16);
        if response {
            let writer = OwnerResponseWriter::new(
                far.clone(),
                response_policy,
                watch::channel(Some(Method::Post)).1,
                Arc::clone(&verdict),
                other,
            )
            .with_body_zstd(body_zstd);
            drive(writer, wire, chunk).await;
        } else {
            let writer = OwnerRequestWriter::new(
                far.clone(),
                request_policy,
                watch::channel(None).0,
                None,
                Arc::clone(&verdict),
                None,
                other,
            )
            .with_body_zstd(body_zstd);
            drive(writer, wire, chunk).await;
        }
        (far.bytes(), far.events(), verdict.get())
    }

    #[tokio::test]
    async fn compressed_records_pass_the_owner_unread_and_unchanged() {
        let (request_policy, response_policy) = policies();
        for response in [false, true] {
            // Mixed kinds, at both ends of the allowed sizes.
            let mut wire = if response {
                response_head(&response_policy, Some(512 + 40 + 16384))
            } else {
                request_head(&request_policy, Some(512 + 40 + 16384))
            };
            wire.extend(zstd_record(512, 16));
            encode_body(&[7; 40], &mut wire);
            wire.extend(zstd_record(16384, 16383));
            wire.extend_from_slice(&END_RECORD);
            for chunk in [1, 7, 4096, wire.len()] {
                let (bytes, events, verdict) = relay(response, true, &wire, chunk).await;
                assert_eq!(bytes, wire, "response={response} chunk={chunk}");
                assert_eq!(events.last().map(String::as_str), Some("fin"));
                assert_eq!(verdict, None);
            }
        }
    }

    /// One case for each way a compressed record can be refused. Nothing
    /// from the refused chunk reaches the far side.
    #[tokio::test]
    async fn a_refused_compressed_record_never_reaches_the_far_side() {
        use Execution::{NotDispatched, Unknown};
        let (request_policy, response_policy) = policies();
        let raw_header = |raw: u16, payload: u32| {
            let mut out = vec![0x05, 0];
            out.extend(raw.to_be_bytes());
            out.extend(payload.to_be_bytes());
            out
        };
        let limit = 1 << 20;
        let over_limit: Vec<u8> = (0..=limit / 16384)
            .flat_map(|_| zstd_record(16384, 512))
            .collect();
        for (label, body_zstd, headed, declared, record, code) in [
            (
                "not negotiated",
                false,
                true,
                None,
                zstd_record(512, 100),
                HttpErrorCode::BadRecord,
            ),
            (
                "too small",
                true,
                true,
                None,
                raw_header(511, 100),
                HttpErrorCode::BadRecord,
            ),
            (
                "too large",
                true,
                true,
                None,
                raw_header(16385, 1000),
                HttpErrorCode::BadRecord,
            ),
            (
                "not smaller",
                true,
                true,
                None,
                raw_header(512, 512),
                HttpErrorCode::BadRecord,
            ),
            (
                "ratio",
                true,
                true,
                None,
                raw_header(16384, 511),
                HttpErrorCode::BadRecord,
            ),
            (
                "before the head",
                true,
                false,
                None,
                zstd_record(512, 100),
                HttpErrorCode::BadRecord,
            ),
            // The original size counts, not the bytes on the wire.
            (
                "declared length",
                true,
                true,
                Some(600),
                zstd_record(601, 100),
                HttpErrorCode::LengthMismatch,
            ),
            (
                "body limit",
                true,
                true,
                None,
                over_limit,
                HttpErrorCode::BodyLimit,
            ),
        ] {
            for response in [false, true] {
                let head = match (headed, response) {
                    (false, _) => Vec::new(),
                    (true, false) => request_head(&request_policy, declared),
                    (true, true) => response_head(&response_policy, declared),
                };
                let mut wire = head.clone();
                wire.extend(&record);
                // The head in its own chunk, then the record's header alone:
                // the refusal must not wait for the payload.
                let chunk = if headed { head.len() } else { wire.len() };
                let (bytes, events, verdict) = relay(response, body_zstd, &wire, chunk).await;
                let detail = verdict.unwrap_or_else(|| panic!("{label}: relayed"));
                assert_eq!(detail.code, code, "{label} response={response}");
                let execution = if response || headed {
                    Unknown
                } else {
                    NotDispatched
                };
                assert_eq!(detail.execution, execution, "{label} response={response}");
                assert!(
                    events
                        .last()
                        .is_some_and(|event| event.starts_with("reset:")),
                    "{label}: {events:?}"
                );
                assert!(!events.iter().any(|event| event == "fin"), "{label}");
                assert!(wire.starts_with(&bytes), "{label}");
                assert!(bytes.len() < wire.len(), "{label}");
            }
        }
    }

    /// The fixture holds must stop inside a compressed record exactly where
    /// they stop inside a plain one.
    #[tokio::test]
    async fn an_armed_hold_stops_inside_a_compressed_record() {
        let record = zstd_record(4096, 200);
        for (point, chunks, held) in [
            (
                HttpRelayHoldPoint::InsideBodyHeader { bytes: 3 },
                vec![&record[..8], &record[8..]],
                3,
            ),
            (
                HttpRelayHoldPoint::InsideBodyPayload,
                vec![&record[..8], &record[8..]],
                8 + 100,
            ),
            // Header and payload in one chunk.
            (
                HttpRelayHoldPoint::InsideBodyPayload,
                vec![&record[..]],
                8 + 100,
            ),
        ] {
            let (request_policy, _) = policies();
            let mut actor = Recorder::default();
            let hold = Arc::new(TestHold::default());
            let (to_ingress, _rx, _) = channel(1 << 16);
            let mut writer = OwnerRequestWriter::new(
                actor.clone(),
                request_policy.clone(),
                watch::channel(None).0,
                Some(Arc::clone(&hold) as Arc<dyn HttpRelayInterposer>),
                Arc::new(OwnerVerdict::default()),
                None,
                to_ingress,
            )
            .with_body_zstd(true);
            let head = request_head(&request_policy, None);
            writer.data(Bytes::from(head.clone())).await.unwrap();
            assert!(hold.arm(point));
            let chunks: Vec<Bytes> = chunks.into_iter().map(Bytes::copy_from_slice).collect();
            let task = tokio::spawn(async move {
                for chunk in chunks {
                    writer.data(chunk).await.unwrap();
                }
            });
            hold.reached().await;
            assert_eq!(actor.bytes().len(), head.len() + held, "{point:?}");
            hold.release();
            task.await.unwrap();
            assert_eq!(actor.bytes()[head.len()..], record[..], "{point:?}");
        }
    }

    #[tokio::test]
    async fn an_armed_hold_stops_the_relay_inside_a_body_header_and_before_fin() {
        let (request_policy, _) = policies();
        let mut actor = Recorder::default();
        let hold = Arc::new(TestHold::default());
        let (to_ingress, _rx, _) = channel(1 << 16);
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            request_policy.clone(),
            watch::channel(None).0,
            Some(Arc::clone(&hold) as Arc<dyn HttpRelayInterposer>),
            Arc::new(OwnerVerdict::default()),
            None,
            to_ingress,
        );
        writer
            .data(Bytes::from(valid_head(&request_policy)))
            .await
            .unwrap();
        let head_len = actor.bytes().len();
        let mut body = Vec::new();
        encode_body(&[9u8; 32], &mut body);
        assert!(hold.arm(HttpRelayHoldPoint::InsideBodyHeader { bytes: 3 }));
        let task = tokio::spawn(async move {
            // The real ingress writes the header and payload as two chunks.
            writer
                .data(Bytes::copy_from_slice(&body[..8]))
                .await
                .unwrap();
            writer
                .data(Bytes::copy_from_slice(&body[8..]))
                .await
                .unwrap();
            writer.data(Bytes::from_static(&END_RECORD)).await.unwrap();
            writer.finish().await.unwrap();
        });
        hold.reached().await;
        assert_eq!(actor.bytes().len(), head_len + 3, "three header bytes only");
        assert!(
            !hold.arm(HttpRelayHoldPoint::BeforeRequestFin),
            "still held"
        );
        hold.release();
        // Re-arm for FIN once the first hold is released.
        loop {
            if hold.arm(HttpRelayHoldPoint::BeforeRequestFin) {
                break;
            }
            tokio::task::yield_now().await;
        }
        hold.reached().await;
        assert!(
            actor
                .events()
                .last()
                .is_some_and(|event| event.starts_with("data"))
        );
        assert!(!actor.events().contains(&"fin".to_owned()));
        hold.release();
        task.await.unwrap();
        assert_eq!(actor.events().last().map(String::as_str), Some("fin"));
    }

    #[test]
    fn coalesced_payload_split_requires_a_real_body_and_bounded_bytes() {
        let mut body = Vec::new();
        encode_body(&[9u8; 4], &mut body);
        assert_eq!(coalesced_body_payload_split(&[]), None);
        assert_eq!(
            coalesced_body_payload_split(&body[..RECORD_HEADER_LEN - 1]),
            None
        );
        assert_eq!(
            coalesced_body_payload_split(&body[..RECORD_HEADER_LEN]),
            None
        );
        assert_eq!(
            coalesced_body_payload_split(&body[..RECORD_HEADER_LEN + 1]),
            Some(RECORD_HEADER_LEN + 1)
        );
        assert_eq!(
            coalesced_body_payload_split(&body),
            Some(RECORD_HEADER_LEN + 2)
        );
        assert_eq!(coalesced_body_payload_split(&END_RECORD), None);

        let mut one_byte_body = Vec::new();
        encode_body(&[9], &mut one_byte_body);
        assert_eq!(coalesced_body_payload_split(&one_byte_body), None);
    }

    #[tokio::test]
    async fn an_armed_payload_hold_stops_a_coalesced_body_record() {
        let (request_policy, _) = policies();
        let mut actor = Recorder::default();
        let hold = Arc::new(TestHold::default());
        let (to_ingress, _rx, _) = channel(1 << 16);
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            request_policy.clone(),
            watch::channel(None).0,
            Some(Arc::clone(&hold) as Arc<dyn HttpRelayInterposer>),
            Arc::new(OwnerVerdict::default()),
            None,
            to_ingress,
        );
        let head = valid_head(&request_policy);
        writer.data(Bytes::from(head.clone())).await.unwrap();
        let head_len = actor.bytes().len();
        let mut body = Vec::new();
        encode_body(&[9u8; 32], &mut body);
        assert!(hold.arm(HttpRelayHoldPoint::InsideBodyPayload));
        let expected = body.clone();
        let task = tokio::spawn(async move {
            writer.data(Bytes::from(body)).await.unwrap();
        });
        hold.reached().await;
        assert!(!task.is_finished());
        assert_eq!(actor.bytes().len(), head_len + RECORD_HEADER_LEN + 16);
        hold.release();
        task.await.unwrap();
        let mut forwarded = head;
        forwarded.extend_from_slice(&expected);
        assert_eq!(actor.bytes(), forwarded);
    }

    #[tokio::test]
    async fn an_armed_payload_hold_stops_a_split_body_payload() {
        let (request_policy, _) = policies();
        let mut actor = Recorder::default();
        let hold = Arc::new(TestHold::default());
        let (to_ingress, _rx, _) = channel(1 << 16);
        let mut writer = OwnerRequestWriter::new(
            actor.clone(),
            request_policy.clone(),
            watch::channel(None).0,
            Some(Arc::clone(&hold) as Arc<dyn HttpRelayInterposer>),
            Arc::new(OwnerVerdict::default()),
            None,
            to_ingress,
        );
        let head = valid_head(&request_policy);
        writer.data(Bytes::from(head.clone())).await.unwrap();
        let body = {
            let mut body = Vec::new();
            encode_body(&[9u8; 32], &mut body);
            body
        };
        writer
            .data(Bytes::copy_from_slice(&body[..RECORD_HEADER_LEN]))
            .await
            .unwrap();
        let before_payload = actor.bytes();
        assert!(hold.arm(HttpRelayHoldPoint::InsideBodyPayload));
        let payload = Bytes::copy_from_slice(&body[RECORD_HEADER_LEN..]);
        let task = tokio::spawn(async move {
            writer.data(payload).await.unwrap();
        });
        hold.reached().await;
        assert!(!task.is_finished());
        assert_eq!(actor.bytes().len(), before_payload.len() + 16);
        hold.release();
        task.await.unwrap();
        let mut forwarded = head;
        forwarded.extend_from_slice(&body);
        assert_eq!(actor.bytes(), forwarded);
    }
}
