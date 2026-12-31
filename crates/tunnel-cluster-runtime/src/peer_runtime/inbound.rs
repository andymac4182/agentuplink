use std::time::Duration;

use http::{Request, Response, StatusCode};
use tokio::time::Instant as TokioInstant;
use tokio_util::sync::CancellationToken;
use tunnel_cluster::{
    envelope::RequestEnvelope,
    membership::VerifiedPeerBinding,
    peer_frame::{ConnectionBudget, PeerRecord, PeerRecordDecoder, PeerRecordKind, StreamBudget},
};
use tunnel_transport::{PeerServerRecv, PeerServerSend, TlsIdentity};

use super::PeerRuntimeError;
use super::types::{
    OWNER_NOT_READY_RETRY_AFTER_MS, PEER_ADMISSION_CAPACITY, PEER_ADMISSION_HEADER,
    PEER_ADMISSION_OWNER_CHANGED, PEER_ADMISSION_OWNER_NOT_READY, PEER_ADMISSION_ROTATION_FREEZE,
    PEER_BODY_ZSTD_HEADER, PEER_BODY_ZSTD_V1, PEER_ERROR_CODE_HEADER, PEER_ERROR_EXECUTION_HEADER,
    PEER_EXIT_LOAD_HEADER, PEER_HTTP_OPENING_HEADER, PEER_HTTP_REOPEN_HEADER, PEER_HTTP_REOPEN_V1,
    PEER_RETRY_AFTER_MS_HEADER, PEER_RETRYABLE_HEADER, STREAM_LIMIT_RETRY_AFTER_MS,
    admission_cancellation_error, classify_clean_peer_eof,
};
use super::wire::{
    Unread, decode_when_room, encode_when_room, finish_server_send, record_send_deadline,
    recv_server_chunk, send_failure_cancels_stream, send_server_chunks, send_server_response,
};
use crate::clock::{HttpOpening, Told};
use crate::membership_runtime::PeerAdmissionCancellation;

/// An incoming peer request after its source mTLS identity, signed binding,
/// route path, and first charged envelope record have been checked.
pub struct InboundPeerRequest {
    pub(super) identity: TlsIdentity,
    pub(super) request: Request<()>,
    pub(super) envelope: RequestEnvelope,
    pub(super) binding: VerifiedPeerBinding,
    pub(super) send: PeerServerSend,
    pub(super) recv: PeerServerRecv,
    pub(super) decoder: PeerRecordDecoder,
    pub(super) unread: Option<Unread>,
    pub(super) admission_cancellation: Option<PeerAdmissionCancellation>,
    pub(super) _connection_budget: ConnectionBudget,
    pub(super) _envelope_record: PeerRecord,
}

impl InboundPeerRequest {
    pub fn admission_cancellation_context(&self) -> Option<PeerAdmissionCancellation> {
        self.admission_cancellation.clone()
    }

    /// Return the authenticated peer certificate metadata.
    #[must_use]
    pub fn identity(&self) -> &TlsIdentity {
        &self.identity
    }

    /// Return the verified signed membership binding.
    #[must_use]
    pub fn binding(&self) -> &VerifiedPeerBinding {
        &self.binding
    }

    /// Return the decoded request envelope.  The owner must still revalidate
    /// its destination, grant, and verified caller context before dispatch.
    #[must_use]
    pub fn envelope(&self) -> &RequestEnvelope {
        &self.envelope
    }

    /// Return the request URI checked against the typed envelope route.
    #[must_use]
    pub fn request(&self) -> &Request<()> {
        &self.request
    }

    /// Reject a request whose authenticated owner is present but has not yet
    /// completed its data-carrier/owner-fence admission.  The request body is
    /// cancelled before response headers are sent, so the peer cannot submit
    /// application bytes before the owner becomes ready.  The response uses
    /// private authenticated headers rather than a body because the caller
    /// has not entered the owner stream yet.
    pub async fn reject_owner_not_ready(self) -> Result<(), PeerRuntimeError> {
        self.reject_retryable_admission(PEER_ADMISSION_OWNER_NOT_READY)
            .await
    }

    /// Reject a request the owner held across a scheduled data-rotation
    /// freeze once the freeze outlasted the bounded hold, or when the hold was
    /// full (task row M3-15).  Same shape as
    /// [`Self::reject_owner_not_ready`], with its own marker, so the ingress
    /// answers the consumer with the distinct scheduled-freeze reason.
    pub async fn reject_rotation_freeze(self) -> Result<(), PeerRuntimeError> {
        self.reject_retryable_admission(PEER_ADMISSION_ROTATION_FREEZE)
            .await
    }

    /// Reject a request whose envelope names an owner token this relay does
    /// not hold (task row M7-C110).  Answered on the request's own stream,
    /// before any body is read, so the refusal costs one stream: returning
    /// without response headers finishes the stream bare, and the ingress's
    /// HTTP/3 client raises that as a connection error that takes down every
    /// other request multiplexed on the same peer connection.
    pub async fn reject_owner_changed(self) -> Result<(), PeerRuntimeError> {
        self.reject_retryable_admission(PEER_ADMISSION_OWNER_CHANGED)
            .await
    }

    /// Refuse a request on its own merits before any body is read (task row
    /// M7-C110): an invalid envelope, a failed consumer authentication, an
    /// inactive device credential.  Answered with response headers and a
    /// finished stream, so the refusal costs one stream rather than the
    /// whole multiplexed peer connection.  Nothing was dispatched.
    pub async fn reject_refused(self, status: StatusCode) -> Result<(), PeerRuntimeError> {
        let (mut send, mut recv) = self.split();
        recv.cancel();
        let response = Response::builder()
            .status(status)
            .header("content-type", "application/octet-stream")
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        send.respond_with_headers(response).await?;
        send.finish().await
    }

    async fn reject_retryable_admission(self, marker: &str) -> Result<(), PeerRuntimeError> {
        let (mut send, mut recv) = self.split();
        recv.cancel();
        let response = Response::builder()
            .status(StatusCode::SERVICE_UNAVAILABLE)
            .header("content-type", "application/octet-stream")
            .header(PEER_ADMISSION_HEADER, marker)
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .header(PEER_RETRYABLE_HEADER, "true")
            .header(
                PEER_RETRY_AFTER_MS_HEADER,
                OWNER_NOT_READY_RETRY_AFTER_MS.to_string(),
            )
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        send.respond_with_headers(response).await?;
        send.finish().await
    }

    /// Reject a consumer stream before body admission because the owner's
    /// bounded logical stream limit is full.  The exact authenticated marker
    /// lets the ingress return HTTP 429 without treating an arbitrary
    /// transport failure as a retryable capacity result.
    pub async fn reject_stream_limit(self) -> Result<(), PeerRuntimeError> {
        let (mut send, mut recv) = self.split();
        recv.cancel();
        let response = Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header("content-type", "application/octet-stream")
            .header(PEER_ADMISSION_HEADER, PEER_ADMISSION_CAPACITY)
            .header(PEER_ERROR_CODE_HEADER, "STREAM_LIMIT")
            .header(PEER_ERROR_EXECUTION_HEADER, "not_dispatched")
            .header(PEER_RETRYABLE_HEADER, "true")
            .header(
                PEER_RETRY_AFTER_MS_HEADER,
                STREAM_LIMIT_RETRY_AFTER_MS.to_string(),
            )
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        send.respond_with_headers(response).await?;
        send.finish().await
    }

    /// Split the incoming request into concurrent owner send/receive halves.
    #[must_use]
    pub fn split(self) -> (InboundPeerSend, InboundPeerRecv) {
        let Self {
            identity,
            request,
            envelope,
            binding,
            send,
            recv,
            decoder,
            unread,
            admission_cancellation,
            _connection_budget,
            _envelope_record,
        } = self;
        let admission_token = admission_cancellation
            .as_ref()
            .map(PeerAdmissionCancellation::token);
        let admission_context = admission_cancellation.clone();
        (
            InboundPeerSend {
                send,
                budget: decoder.stream_budget().clone(),
                admission_context: admission_context.clone(),
            },
            InboundPeerRecv {
                identity,
                request,
                envelope,
                binding,
                recv,
                decoder,
                unread,
                admission_cancellation: admission_token,
                admission_context,
                _connection_budget,
                _envelope_record,
            },
        )
    }
}

/// What the other relay said about BODY_ZSTD records.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerBodyZstd {
    Absent,
    V1,
    /// Repeated, or not a value this relay knows. It counts as absent.
    Unexpected,
}

impl PeerBodyZstd {
    pub fn read(headers: &http::HeaderMap) -> Self {
        let mut values = headers.get_all(PEER_BODY_ZSTD_HEADER).iter();
        match (values.next(), values.next()) {
            (None, _) => Self::Absent,
            (Some(value), None) if value == PEER_BODY_ZSTD_V1 => Self::V1,
            _ => Self::Unexpected,
        }
    }
}

/// Take what an owner says of its exit off the head that answers a forwarded
/// call, and keep it beside the head as a [`Told`].  Only the relays' own link
/// carries that head: the caller's and the exit's headers travel as records
/// behind it.  An older owner says nothing, and anything but one pair of
/// plain numbers counts as nothing.
pub(super) fn take_exit_load(response: &mut Response<()>) {
    let told = {
        let mut values = response.headers().get_all(PEER_EXIT_LOAD_HEADER).iter();
        match (values.next(), values.next()) {
            (Some(value), None) => value.to_str().ok().and_then(Told::read),
            _ => None,
        }
    };
    response.headers_mut().remove(PEER_EXIT_LOAD_HEADER);
    if let Some(told) = told {
        response.extensions_mut().insert(told);
    }
}

/// What an ingress relay tells the owner about a forwarded HTTP request.
/// Every part is optional, and an older owner ignores each of them.
#[derive(Clone, Copy, Debug)]
pub struct ForwardHints {
    /// The ingress can handle BODY_ZSTD records on this stream.
    pub body_zstd: bool,
    pub opening: HttpOpening,
    /// The ingress can open this call once more.
    pub reopens: bool,
}

impl ForwardHints {
    /// For a request that is not a forwarded HTTP one.
    pub const NONE: Self = Self {
        body_zstd: false,
        opening: HttpOpening::Ordinary,
        reopens: false,
    };

    pub(super) fn write(self, headers: &mut http::HeaderMap) {
        if self.body_zstd {
            set_body_zstd(headers);
        }
        if let Some(value) = self
            .opening
            .peer_value()
            .and_then(|value| http::HeaderValue::try_from(value).ok())
        {
            headers.insert(PEER_HTTP_OPENING_HEADER, value);
        }
        if self.reopens {
            headers.insert(
                PEER_HTTP_REOPEN_HEADER,
                http::HeaderValue::from_static(PEER_HTTP_REOPEN_V1),
            );
        }
    }

    /// Whether the ingress said that it can open this call once more.
    pub fn reopens(headers: &http::HeaderMap) -> bool {
        let mut values = headers.get_all(PEER_HTTP_REOPEN_HEADER).iter();
        matches!((values.next(), values.next()), (Some(value), None) if value == PEER_HTTP_REOPEN_V1)
    }

    /// The opening counts only once. Repeated or unknown, it is ordinary.
    pub fn opening(headers: &http::HeaderMap) -> HttpOpening {
        let mut values = headers.get_all(PEER_HTTP_OPENING_HEADER).iter();
        match (values.next(), values.next()) {
            (Some(value), None) => value
                .to_str()
                .map_or(HttpOpening::Ordinary, HttpOpening::from_peer_value),
            _ => HttpOpening::Ordinary,
        }
    }
}

pub(super) fn set_body_zstd(headers: &mut http::HeaderMap) {
    headers.insert(
        PEER_BODY_ZSTD_HEADER,
        http::HeaderValue::from_static(PEER_BODY_ZSTD_V1),
    );
}

/// Owner response half for an incoming peer request.
pub struct InboundPeerSend {
    pub(super) send: PeerServerSend,
    pub(super) budget: StreamBudget,
    admission_context: Option<PeerAdmissionCancellation>,
}

impl InboundPeerSend {
    pub async fn respond_with_headers(
        &mut self,
        response: Response<()>,
    ) -> Result<(), PeerRuntimeError> {
        send_server_response(&mut self.send, response, self.admission_context.as_ref()).await
    }

    /// Accept a forwarded HTTP stream, telling the ingress whether it uses
    /// BODY_ZSTD records.
    pub async fn accept_http_stream(
        &mut self,
        body_zstd: bool,
        exit: Option<Told>,
    ) -> Result<(), PeerRuntimeError> {
        let mut response = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/octet-stream")
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        if body_zstd {
            set_body_zstd(response.headers_mut());
        }
        if let Some(value) = exit.and_then(|told| told.to_string().try_into().ok()) {
            response.headers_mut().insert(PEER_EXIT_LOAD_HEADER, value);
        }
        self.respond_with_headers(response).await
    }

    /// Send response headers exactly once.
    pub async fn respond(&mut self, status: StatusCode) -> Result<(), PeerRuntimeError> {
        let response = Response::builder()
            .status(status)
            .header("content-type", "application/octet-stream")
            .body(())
            .map_err(|_| PeerRuntimeError::Closed)?;
        self.respond_with_headers(response).await
    }

    /// Send one complete response WebSocket message.
    pub async fn send_message(
        &mut self,
        kind: PeerRecordKind,
        body: &[u8],
    ) -> Result<(), PeerRuntimeError> {
        self.send_parts(kind, &[body]).await
    }

    /// [`Self::send_message`] for a body the caller holds in pieces.
    pub async fn send_parts(
        &mut self,
        kind: PeerRecordKind,
        parts: &[&[u8]],
    ) -> Result<(), PeerRuntimeError> {
        let admission = self.admission_context.as_ref();
        let deadline = record_send_deadline(&self.budget, admission);
        let encoded = encode_when_room(&self.budget, kind, parts, deadline, admission).await;
        let result = match encoded {
            Ok(record) => {
                send_server_chunks(&mut self.send, record.wire(), deadline, admission).await
            }
            Err(error) => Err(error),
        };
        if send_failure_cancels_stream(&result) {
            self.send.cancel();
        }
        result
    }

    /// Finish the response body.
    pub async fn finish(&mut self) -> Result<(), PeerRuntimeError> {
        finish_server_send(&mut self.send, self.admission_context.as_ref()).await
    }

    /// Cancel the response direction.
    pub fn cancel(&mut self) {
        self.send.cancel();
    }
}

/// Owner receive half for an incoming peer request.
pub struct InboundPeerRecv {
    pub(super) identity: TlsIdentity,
    pub(super) request: Request<()>,
    pub(super) envelope: RequestEnvelope,
    pub(super) binding: VerifiedPeerBinding,
    pub(super) recv: PeerServerRecv,
    pub(super) decoder: PeerRecordDecoder,
    pub(super) unread: Option<Unread>,
    admission_cancellation: Option<CancellationToken>,
    admission_context: Option<PeerAdmissionCancellation>,
    pub(super) _connection_budget: ConnectionBudget,
    pub(super) _envelope_record: PeerRecord,
}

impl InboundPeerRecv {
    #[cfg(any(test, feature = "test-support"))]
    #[allow(clippy::too_many_arguments)]
    pub fn new_for_test(
        identity: TlsIdentity,
        request: Request<()>,
        envelope: RequestEnvelope,
        binding: VerifiedPeerBinding,
        recv: PeerServerRecv,
        budget: StreamBudget,
        admission_context: Option<PeerAdmissionCancellation>,
        connection_budget: ConnectionBudget,
        envelope_record: PeerRecord,
    ) -> Self {
        Self {
            identity,
            request,
            envelope,
            binding,
            recv,
            decoder: PeerRecordDecoder::new(budget),
            unread: None,
            admission_cancellation: admission_context
                .as_ref()
                .map(PeerAdmissionCancellation::token),
            admission_context,
            _connection_budget: connection_budget,
            _envelope_record: envelope_record,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn decoder_budget_for_test(&self) -> StreamBudget {
        self.decoder.stream_budget().clone()
    }
    /// Configured peer idle bound. Control heartbeats use a shorter cadence
    /// while retaining this bound for a peer that stops sending anything.
    #[must_use]
    pub fn idle_timeout(&self) -> Duration {
        self.recv.idle_timeout()
    }

    /// Return the peer identity for owner-side diagnostics.
    #[must_use]
    pub fn identity(&self) -> &TlsIdentity {
        &self.identity
    }

    /// Return the verified source membership binding.
    #[must_use]
    pub fn binding(&self) -> &VerifiedPeerBinding {
        &self.binding
    }

    /// Return the validated route envelope.
    #[must_use]
    pub fn envelope(&self) -> &RequestEnvelope {
        &self.envelope
    }

    /// Return the authenticated HTTP/3 request metadata.
    #[must_use]
    pub fn request(&self) -> &Request<()> {
        &self.request
    }

    /// Receive one complete peer record under the transport idle timeout.
    pub async fn recv_message(&mut self) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        self.recv_message_with(None).await
    }

    /// Receive one complete peer record under the caller's absolute deadline
    /// instead of the transport idle timeout.
    ///
    /// Used while this side's response is parked: the peer is legitimately
    /// silent until it is answered, so only resets, cancellation, request end
    /// and malformed records end the read early, and the caller's own bound
    /// (the consumer's absolute authorization deadline) applies otherwise.
    pub async fn recv_message_until(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        self.recv_message_with(Some(deadline)).await
    }

    async fn recv_message_with(
        &mut self,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<Option<PeerRecord>, PeerRuntimeError> {
        if self
            .admission_cancellation
            .as_ref()
            .is_some_and(|token| token.is_cancelled())
        {
            self.recv.cancel();
            return Err(admission_cancellation_error(
                self.admission_context.as_ref(),
            ));
        }
        loop {
            if self.unread.is_some() {
                let deadline =
                    deadline.unwrap_or_else(|| TokioInstant::now() + self.recv.idle_timeout());
                let admission = self.admission_context.as_ref();
                let decoded =
                    decode_when_room(&mut self.decoder, &mut self.unread, deadline, admission);
                let Some(record) = decoded.await? else {
                    continue;
                };
                if self
                    .admission_cancellation
                    .as_ref()
                    .is_some_and(|token| token.is_cancelled())
                {
                    self.recv.cancel();
                    return Err(admission_cancellation_error(
                        self.admission_context.as_ref(),
                    ));
                }
                return Ok(Some(record));
            }
            let Some(chunk) =
                recv_server_chunk(&mut self.recv, self.admission_context.as_ref(), deadline)
                    .await?
            else {
                self.decoder.finish()?;
                return classify_clean_peer_eof(self.admission_context.as_ref());
            };
            self.unread = Some(chunk.into());
        }
    }

    /// Cancel the request direction.
    pub fn cancel(&mut self) {
        self.recv.cancel();
    }
}
