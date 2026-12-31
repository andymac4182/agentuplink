//! Authenticated, message-preserving 9P sessions over the private HTTP/3 hop.
//! Reuse the owner pump for framing, actor credit and terminal decisions.
//! Headers negotiate the version before public upgrade. Each subsequent
//! consumer chunk carries one complete 9P message in either direction.

use super::*;
use crate::actor::RelayError;
use crate::http::{self, RemoteConsumerAdmission};
use crate::peer_fault_diagnostics::PeerFaultObserver;
use crate::peer_runtime::{
    InboundPeerRequest, PeerOpenDiagnostic, PeerOpenDiagnosticStage, PeerRuntimeError,
};
use axum::extract::ws::CloseFrame;
use bytes::Bytes;
use tokio::time::Instant;
use tunnel_cluster::envelope::FilesystemStreamProfile;
use tunnel_cluster::peer_frame::{PeerRecord, PeerRecordKind};

pub(super) enum Admission {
    Local(Box<OwnerSession>),
    Remote(Box<RemoteConsumerAdmission>),
}

const PROFILE_HEADER: &str = "x-agent-tunnel-stream-profile";

/// A generic success from a peer with no 9P support cannot authorize a 101.
pub(in crate::http) fn accepted(response: &axum::http::Response<()>) -> bool {
    let mut profiles = response.headers().get_all(PROFILE_HEADER).iter();
    response.status() == StatusCode::OK
        && profiles
            .next()
            .is_some_and(|header| header == FilesystemStreamProfile::VERSION)
        && profiles.next().is_none()
}

fn response() -> Result<axum::http::Response<()>, PeerRuntimeError> {
    axum::http::Response::builder()
        .status(StatusCode::OK)
        .header("content-type", "application/octet-stream")
        .header(PROFILE_HEADER, FilesystemStreamProfile::VERSION)
        .body(())
        .map_err(|_| PeerRuntimeError::Closed)
}

fn unavailable() -> Response {
    fs_error(
        StatusCode::SERVICE_UNAVAILABLE,
        "BACKEND_UNAVAILABLE",
        "the owner is unavailable",
    )
}

fn changed() -> Response {
    fs_error(
        StatusCode::CONFLICT,
        "CAPABILITIES_CHANGED",
        "the grant revision changed",
    )
}

fn denied() -> Response {
    fs_error(
        StatusCode::FORBIDDEN,
        "ACCESS_DENIED",
        "filesystem access was denied",
    )
}

fn refused(error: PeerRuntimeError) -> Response {
    match error {
        PeerRuntimeError::Routing(crate::routing::OwnerRoutingError::NoLiveOwner(_)) => {
            fs_admission_refusal(&RelayError::DeviceOffline)
        }
        PeerRuntimeError::RemoteStatus(StatusCode::CONFLICT) => changed(),
        PeerRuntimeError::RemoteStatus(StatusCode::FORBIDDEN) => denied(),
        PeerRuntimeError::RemoteStatus(StatusCode::UNAUTHORIZED) => fs_error(
            StatusCode::UNAUTHORIZED,
            "UNAUTHENTICATED",
            "credentials no longer valid",
        ),
        PeerRuntimeError::RotationFreeze { .. } => super::rotation_freeze_fs_error(),
        PeerRuntimeError::Capacity { .. } => fs_admission_refusal(&RelayError::StreamLimit),
        _ => unavailable(),
    }
}

pub(super) async fn open(state: &HttpState, admitted: Admitted) -> Result<Admission, Response> {
    let scope = OwnerScope::new(admitted.grant.tenant_id, admitted.device_id);
    let catalog = state.catalog.as_ref().ok_or_else(unavailable)?;
    let service = admitted.service_id;
    let expected = admitted.grant.revision;
    let budget = state.limits.operation_timeout;
    let route = match &state.peer {
        Some(peer) => Some(
            peer.resolve_fresh(scope, Utc::now())
                .await
                .map_err(refused)?,
        ),
        None => None,
    };
    let session = match (&state.peer, &route) {
        (Some(peer), Some(route @ OwnerRoute::Remote { .. })) => {
            let barrier = if let Some(barrier) = &state.peer_admission_barrier {
                let scope =
                    http::PeerAdmissionScope::from_route(route, service).ok_or_else(unavailable)?;
                Some((barrier.as_ref(), scope))
            } else {
                None
            };
            let admission = http::open_remote_consumer_admission(
                peer,
                route,
                service,
                &admitted.caller,
                tunnel_catalog::CallerRoute::WebSocketUpgrade,
                true,
                http::StreamProfile::Filesystem { revision: expected },
                Uuid::new_v4().to_string(),
                barrier,
                budget,
                &PeerOpenDiagnostic::new(),
            )
            .await
            .map_err(refused)?;
            Admission::Remote(Box::new(admission))
        }
        _ => {
            let registration = state
                .handle
                .open_fs_stream(
                    admitted.consumer.clone(),
                    admitted.device_id,
                    admitted.service_id,
                    admitted.grant,
                    admitted.consumer_expires_at,
                    None,
                    capability_metadata(admitted.capabilities),
                )
                .await
                .map_err(|err| fs_admission_refusal(&err))?;
            Admission::Local(Box::new(OwnerSession::new(
                &state.handle,
                registration,
                None,
            )))
        }
    };

    // Neither the initial catalog snapshot nor a successful owner admission
    // proves that the same session is still authorized at the upgrade boundary.
    // Any early return drops the admission, including a timed-out authority read.
    if let Some(barrier) = &state.consumer_upgrade_barrier {
        barrier.wait_before_upgrade(budget).await;
    }
    let now = Utc::now();
    let current = catalog
        .authorize(&admitted.consumer, admitted.device_id, service, now, now)
        .await
        .map_err(|_| unavailable())?
        .ok_or_else(denied)?;
    if current.revision != expected {
        return Err(changed());
    }
    if !current.permissions.allows(crate::FS_SESSION_OPERATION)
        || derive_capabilities(&current) != admitted.capabilities
    {
        return Err(denied());
    }
    if let Some(route) = &route {
        http::revalidate_owner_before_upgrade(catalog, route, budget)
            .await
            .map_err(refused)?;
    }
    if current.valid_until.min(admitted.consumer_expires_at) <= Utc::now() {
        return Err(denied());
    }
    if !cluster_is_ready(state)
        || matches!(&session, Admission::Remote(remote)
        if remote.recv.as_ref().is_none_or(crate::peer_runtime::PeerExchangeRecv::admission_lost))
    {
        return Err(unavailable());
    }
    Ok(session)
}

/// Keep the receive reservation attached until the actor or socket releases
/// the last reference. The five-byte provider header stays on the device hop.
fn charged_message(record: PeerRecord) -> Result<Message, PeerRuntimeError> {
    if record.kind() != PeerRecordKind::ConsumerChunk {
        return Err(PeerRuntimeError::UnexpectedRecord(record.kind()));
    }
    let body = record.into_charged_body().ok_or(PeerRuntimeError::Closed)?;
    Ok(Message::Binary(Bytes::from_owner(body)))
}

fn until(expires: chrono::DateTime<Utc>) -> Instant {
    Instant::now() + (expires - Utc::now()).to_std().unwrap_or_default()
}

// Only a known reason and its own numeric code may cross to a public socket.
fn received_close(body: &[u8]) -> Option<CloseFrame> {
    if let Some(frame) = http::forwarded_refusal_close(body) {
        return Some(frame);
    }
    let (number, reason) = body.split_first_chunk::<2>()?;
    let code = u16::from_be_bytes(*number);
    SessionErrorCode::ALL
        .into_iter()
        .find(|candidate| {
            candidate.close_code() == Some(code)
                && tunnel_fs_core::close_reason(*candidate).as_bytes() == reason
        })
        .and_then(close_frame)
}

/// No application queue. Poll each direction independently, holding at most
/// one message under backpressure on each side. Dropping either future drops
/// its in-flight operation, with no resubmission.
pub(super) async fn bridge(
    socket: WebSocket,
    admission: RemoteConsumerAdmission,
    expires: chrono::DateTime<Utc>,
) {
    let (_, mut send, mut recv) = admission.into_parts();
    let (mut sink, mut stream) = socket.split();
    let deadline = until(expires);
    let lost = || close_frame(SessionErrorCode::SessionLost);
    let mut writing_reply = false;
    let frame = {
        let to_owner = async {
            while let Some(Ok(message)) = stream.next().await {
                match message {
                    Message::Binary(bytes) => {
                        if decode_exact(&bytes, MAX_MESSAGE_BYTES).is_err() {
                            return close_frame(SessionErrorCode::ProtocolViolation);
                        }
                        if send
                            .send_message(PeerRecordKind::ConsumerChunk, &bytes)
                            .await
                            .is_err()
                        {
                            return lost();
                        }
                    }
                    Message::Ping(_) | Message::Pong(_) => {}
                    Message::Close(_) => return None,
                    Message::Text(_) => return close_frame(SessionErrorCode::ProtocolViolation),
                }
            }
            None
        };
        let from_owner = async {
            while let Ok(Some(record)) = recv.recv_message_until(deadline).await {
                match record.kind() {
                    PeerRecordKind::ConsumerChunk => {
                        if decode_exact(record.body(), MAX_MESSAGE_BYTES).is_err() {
                            return lost();
                        }
                        let Ok(message) = charged_message(record) else {
                            return lost();
                        };
                        writing_reply = true;
                        if !matches!(timeout(WRITE_TIMEOUT, sink.send(message)).await, Ok(Ok(()))) {
                            return lost();
                        }
                        writing_reply = false;
                    }
                    PeerRecordKind::Close => return received_close(record.body()).or_else(lost),
                    _ => return lost(),
                }
            }
            lost()
        };
        tokio::select! {
            biased;
            () = tokio::time::sleep_until(deadline) => close_frame(SessionErrorCode::AuthExpired),
            result = from_owner => result,
            result = to_owner => result,
        }
    };
    send.cancel();
    recv.cancel();
    // An interrupted send may still have file bytes buffered in the sink.
    // Drop the socket in that case. Sending a close could flush those bytes
    // after expiry or cancellation.
    if !writing_reply {
        let _ = timeout(CLOSE_TIMEOUT, sink.send(Message::Close(frame))).await;
    }
}

/// Called only after the common peer, envelope, exact owner, lease and
/// caller-context checks have passed. Re-read the owner's own catalog.
pub(in crate::http) async fn at_owner(
    request: InboundPeerRequest,
    handle: &crate::RelayHandle,
    catalog: &tunnel_catalog::SharedCatalog,
    access: tunnel_catalog::ValidatedAccessToken,
    metadata: &[u8],
    fault: &PeerFaultObserver,
) -> Result<(), PeerRuntimeError> {
    let Some(profile) = FilesystemStreamProfile::decode(metadata) else {
        return request.reject_refused(StatusCode::BAD_REQUEST).await;
    };
    let envelope = request.envelope();
    let device_id = envelope.destination.device_id;
    let service_id = envelope.destination.service_id;
    let request_id = envelope.request_id.clone();
    let (grant, description) = match http::owner_stream_grant_of_type(
        catalog,
        &access.consumer,
        device_id,
        service_id,
        access.expires_at,
        crate::FS_SERVICE_TYPE,
        crate::FS_SESSION_OPERATION,
        None,
    )
    .await
    {
        Ok(pair) => pair,
        Err(err) => {
            http::refuse_peer_admission(request, &err).await;
            return Err(err);
        }
    };
    if grant.revision != profile.grant_revision {
        return request.reject_refused(StatusCode::CONFLICT).await;
    }
    let capabilities = derive_capabilities(&grant);
    if export_case_sensitivity(&description).is_err()
        || grant.valid_until <= Utc::now()
        || !admits_session(capabilities)
    {
        return request.reject_refused(StatusCode::FORBIDDEN).await;
    }
    let context = request.admission_cancellation_context();
    let registration = match handle
        .open_fs_stream(
            access.consumer,
            device_id,
            service_id,
            grant,
            access.expires_at,
            Some((request_id, context.clone())),
            capability_metadata(capabilities),
        )
        .await
    {
        Ok(registration) => registration,
        Err(RelayError::OwnerNotReady | RelayError::DeviceOffline) => {
            return request.reject_owner_not_ready().await;
        }
        Err(RelayError::RotationFreeze) => return request.reject_rotation_freeze().await,
        Err(RelayError::StreamLimit) => return request.reject_stream_limit().await,
        Err(_) => {
            return request
                .reject_refused(StatusCode::SERVICE_UNAVAILABLE)
                .await;
        }
    };
    let session = OwnerSession::new(handle, registration, context);
    let (mut send, recv) = request.split();
    send.respond_with_headers(response()?).await?;
    fault.mark(PeerOpenDiagnosticStage::Body);
    let deadline = until(access.expires_at);
    // Both local and forwarded sessions run the normal owner pump. It owns
    // decode_exact, the provider RecordDecoder and all terminal precedence.
    let handle = Arc::new(handle.clone());
    let input = futures_util::stream::unfold(
        (recv, Arc::clone(&handle)),
        move |(mut recv, handle)| async move {
            let item = match recv.recv_message_until(deadline).await {
                Ok(Some(record)) => {
                    charged_message(record).inspect(|_| handle.record_consumer_chunk_read())
                }
                Ok(None) => return None,
                Err(err) => Err(err),
            };
            Some((item, (recv, handle)))
        },
    );
    let output = futures_util::sink::unfold(send, |mut send, message: Message| async move {
        match message {
            Message::Binary(body) => {
                send.send_message(PeerRecordKind::ConsumerChunk, &body)
                    .await?
            }
            Message::Close(frame) => {
                if let Some(frame) = frame {
                    let mut bytes = frame.code.to_be_bytes().to_vec();
                    bytes.extend_from_slice(frame.reason.as_bytes());
                    send.send_message(PeerRecordKind::Close, &bytes).await?;
                }
                send.finish().await?;
            }
            _ => return Err(PeerRuntimeError::Closed),
        }
        Ok(send)
    });
    pump(
        Box::pin(output),
        Box::pin(input),
        handle,
        session,
        access.expires_at,
    )
    .await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_cluster::peer_frame::{
        ConnectionBudget, MAX_CONSUMER_CHUNK_BODY, PREFIX_LEN, STREAM_BYTE_BUDGET,
    };
    use tunnel_fs_ninep::{
        COUNTED_REPLY_OVERHEAD, Frame, Message as NinepMessage, WRITE_REQUEST_OVERHEAD,
    };

    #[test]
    fn maximum_read_and_write_keep_their_charge_until_the_last_receiver_drops() {
        let connection = ConnectionBudget::new();
        let budget = connection.open_stream().unwrap();
        for message in [
            NinepMessage::Twrite {
                fid: 4,
                offset: 0,
                data: vec![0xa5; (MAX_MESSAGE_BYTES - WRITE_REQUEST_OVERHEAD) as usize],
            },
            NinepMessage::Rread {
                data: vec![0x5a; (MAX_MESSAGE_BYTES - COUNTED_REPLY_OVERHEAD) as usize],
            },
        ] {
            let frame = Frame::new(17, message);
            let mut bytes = Vec::new();
            frame.encode(MAX_MESSAGE_BYTES, &mut bytes).unwrap();
            assert_eq!(bytes.len(), MAX_CONSUMER_CHUNK_BODY);
            let record = budget
                .record(PeerRecordKind::ConsumerChunk, bytes.into())
                .unwrap();
            let Message::Binary(body) = charged_message(record).unwrap() else {
                panic!("expected a binary 9P message");
            };
            assert_eq!(decode_exact(&body, MAX_MESSAGE_BYTES).unwrap(), frame);
            let held = body.clone();
            drop(body);
            let charge = PREFIX_LEN + MAX_CONSUMER_CHUNK_BODY;
            assert_eq!(connection.reserved_bytes(), charge);
            assert_eq!(budget.reserved_bytes(), charge);
            drop(held);
            assert_eq!(connection.reserved_bytes(), 0);
            assert_eq!(budget.reserved_bytes(), 0);
        }
    }

    #[test]
    fn a_saturated_stream_cannot_spend_another_streams_budget() {
        let connection = ConnectionBudget::new();
        let full = connection.open_stream().unwrap();
        let other = connection.open_stream().unwrap();
        let mut held = Vec::new();
        let maximum = Bytes::from(vec![0; MAX_CONSUMER_CHUNK_BODY]);
        for _ in 0..STREAM_BYTE_BUDGET / (PREFIX_LEN + MAX_CONSUMER_CHUNK_BODY) {
            let record = full
                .record(PeerRecordKind::ConsumerChunk, maximum.clone())
                .unwrap();
            held.push(charged_message(record).unwrap());
        }
        assert!(full.record(PeerRecordKind::ConsumerChunk, maximum).is_err());
        let independent = other
            .record_from_slice(PeerRecordKind::ConsumerChunk, b"other")
            .unwrap();
        let independent_charge = independent.encoded_len();
        drop(held);
        assert_eq!(full.reserved_bytes(), 0);
        assert_eq!(connection.reserved_bytes(), independent_charge);
        drop(independent);
        assert_eq!(connection.reserved_bytes(), 0);
        let wrong_kind = full
            .record(PeerRecordKind::Keepalive, Bytes::new())
            .unwrap();
        assert!(charged_message(wrong_kind).is_err());
        assert_eq!(full.reserved_bytes(), 0);
        assert!(
            charged_message(
                PeerRecord::from_slice(PeerRecordKind::ConsumerChunk, b"uncharged").unwrap()
            )
            .is_err()
        );
    }

    #[test]
    fn peer_requires_exactly_one_matching_owner_acknowledgement() {
        let mut head = response().unwrap();
        assert!(accepted(&head));
        *head.status_mut() = StatusCode::NO_CONTENT;
        assert!(!accepted(&head));
        *head.status_mut() = StatusCode::OK;
        head.headers_mut()
            .append(PROFILE_HEADER, "9P/1".parse().unwrap());
        assert!(!accepted(&head));
        head.headers_mut()
            .insert(PROFILE_HEADER, "9P/2".parse().unwrap());
        assert!(!accepted(&head));
        head.headers_mut().remove(PROFILE_HEADER);
        assert!(!accepted(&head));
    }

    #[test]
    fn peer_accepts_only_typed_closes() {
        for code in SessionErrorCode::ALL {
            let Some(number) = code.close_code() else {
                continue;
            };
            let mut bytes = number.to_be_bytes().to_vec();
            bytes.extend_from_slice(tunnel_fs_core::close_reason(code).as_bytes());
            assert_eq!(received_close(&bytes).unwrap().code, number);
            bytes.push(b'?');
            assert!(received_close(&bytes).is_none());
        }
        for id in ["ROTATION_FREEZE", "RESOURCE_EXHAUSTED", "DEVICE_REJECTED"] {
            let bytes = http::open_refusal_close_record(Some(id)).unwrap();
            assert!(received_close(&bytes).is_some());
        }
        assert!(received_close(&[]).is_none());
        assert!(received_close(&1008_u16.to_be_bytes()).is_none());
    }

    /// M4-47: an admitted owner-side QueueExhausted terminal uses the
    /// existing typed Close record on one private hop and arrives as the
    /// filesystem's retryable public close.
    #[test]
    fn an_admitted_queue_exhaustion_close_round_trips_one_hop() {
        let body = http::open_refusal_close_record(Some("RESOURCE_EXHAUSTED"))
            .expect("the existing close body is bounded");
        let frame = received_close(&body).expect("the hop accepts the typed close");
        assert_eq!(frame.code, 1013);
        assert_eq!(frame.reason.as_str(), "RESOURCE_EXHAUSTED");
    }
}
