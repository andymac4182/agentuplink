use std::future::Future;

use bytes::Bytes;
use http::Response;
use mesh_http::ReceivedChunk;
use tokio::time::Instant as TokioInstant;
use tunnel_cluster::peer_frame::{
    EncodedRecord, PeerFrameError, PeerRecord, PeerRecordDecoder, PeerRecordKind, StreamBudget,
};
use tunnel_transport::{
    PeerClientRecv, PeerClientSend, PeerSendBody, PeerServerRecv, PeerServerSend,
    PeerTransportError,
};

use super::PeerRuntimeError;
use super::types::{admission_cancellation_error, attribute_admission_failure};
use crate::membership_runtime::PeerAdmissionCancellation;

/// Create the absolute deadline for one peer record send.
///
/// The deadline comes from the record's own stream budget and is created once,
/// before the first physical write, rather than as a fresh relative timer per
/// physical write.  When the admission carries its own signed trust boundary
/// the earlier instant wins, so a send can never outlive the authorization it
/// was admitted under.  EC-029 requires exactly this: every physical write of
/// a peer record is bounded by an instant fixed before the record started.
pub(super) fn record_send_deadline(
    budget: &StreamBudget,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> TokioInstant {
    let deadline = TokioInstant::now() + budget.record_send_budget();
    match admission_cancellation.and_then(PeerAdmissionCancellation::expires_at) {
        Some(expires_at) => deadline.min(TokioInstant::from_std(expires_at)),
        None => deadline,
    }
}

/// Whether a send outcome must cancel the stream before it is reported.
///
/// A bounded send that elapsed leaves a peer that is not reading: the stream
/// is reset so the owning pump terminates and can be joined, instead of being
/// left half open for the connection idle timeout to collect.
pub(super) fn send_failure_cancels_stream(result: &Result<(), PeerRuntimeError>) -> bool {
    matches!(
        result,
        Err(PeerRuntimeError::Closed
            | PeerRuntimeError::MembershipExpired
            | PeerRuntimeError::Transport(PeerTransportError::Timeout))
    )
}

pub(super) async fn send_record(
    send: &mut PeerClientSend,
    record: &EncodedRecord,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    send_client_chunks(send, record.wire(), deadline, admission_cancellation).await
}

/// Encode one record as soon as its budgets have room for it, until the
/// deadline of its send.  Nothing of it has been sent when this fails.
pub(super) async fn encode_when_room(
    budget: &StreamBudget,
    kind: PeerRecordKind,
    parts: &[&[u8]],
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<EncodedRecord, PeerRuntimeError> {
    let encoded = budget.when_there_is_room(|| budget.encode_parts(kind, parts));
    within_admission(encoded, deadline, admission_cancellation).await
}

/// `waiting` for room in the record budgets, until `deadline` or the end of
/// the admission.
pub(super) async fn within_admission<T>(
    waiting: impl Future<Output = Result<T, PeerFrameError>>,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<T, PeerRuntimeError> {
    let cancelled = async {
        match admission_cancellation {
            Some(admission) => admission.cancelled().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {
        biased;
        // First, so that room there is needs no timer.
        done = waiting => done.map_err(Into::into),
        _ = cancelled => Err(admission_cancellation_error(admission_cancellation)),
        () = tokio::time::sleep_until(deadline) => {
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
        }
    }
}

/// Own the transport charge until the last byte is decoded, including
/// across cancelled waits. No other reader needs a shared reservation.
pub(super) struct Unread {
    chunk: ReceivedChunk,
    decoded: usize,
}

impl From<ReceivedChunk> for Unread {
    fn from(chunk: ReceivedChunk) -> Self {
        Self { chunk, decoded: 0 }
    }
}

/// Decode the next record of `unread`, or what there is of it, with a wait for
/// room in the record budgets.  A caller that drops this wait can come back: what isn't decoded
/// stays in `unread`.
pub(super) async fn decode_when_room(
    decoder: &mut PeerRecordDecoder,
    unread: &mut Option<Unread>,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<Option<PeerRecord>, PeerRuntimeError> {
    let Some(Unread { chunk, decoded }) = unread else {
        return Ok(None);
    };
    let rest = &chunk.as_ref()[*decoded..];
    let budget = decoder.stream_budget().clone();
    let decoding = budget.when_there_is_room(|| decoder.push_first(rest));
    let (part, record) = within_admission(decoding, deadline, admission_cancellation).await?;
    *decoded += part;
    if part == rest.len() {
        *unread = None;
    }
    Ok(record)
}

pub(super) async fn send_client_chunks(
    send: &mut PeerClientSend,
    bytes: Bytes,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    let result = if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.send_body_until(PeerSendBody::Owned(bytes), deadline) => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        }
    } else {
        // The absolute deadline is the only bound on this branch, so it must
        // not be omitted: there is no admission token to cancel the write.
        send.send_body_until(PeerSendBody::Owned(bytes), deadline)
            .await
            .map_err(Into::into)
    };
    if send_failure_cancels_stream(&result) {
        send.cancel();
    }
    result
}

pub(super) async fn send_server_chunks(
    send: &mut PeerServerSend,
    bytes: Bytes,
    deadline: TokioInstant,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    let result = if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.send_body_until(PeerSendBody::Owned(bytes), deadline) => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        }
    } else {
        // See `send_client_chunks`: the absolute deadline is the only bound
        // when no admission context exists for this stream.
        send.send_body_until(PeerSendBody::Owned(bytes), deadline)
            .await
            .map_err(Into::into)
    };
    if send_failure_cancels_stream(&result) {
        send.cancel();
    }
    result
}

pub(super) async fn finish_client_send(
    send: &mut PeerClientSend,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.finish() => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            send.cancel();
        }
        result
    } else {
        send.finish().await.map_err(Into::into)
    }
}

pub(super) async fn finish_server_send(
    send: &mut PeerServerSend,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.finish() => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            send.cancel();
        }
        result
    } else {
        send.finish().await.map_err(Into::into)
    }
}

pub(super) async fn send_server_response(
    send: &mut PeerServerSend,
    response: Response<()>,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<(), PeerRuntimeError> {
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            send.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = send.send_response(response) => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            send.cancel();
        }
        result
    } else {
        send.send_response(response).await.map_err(Into::into)
    }
}

pub(super) async fn recv_client_response(
    recv: &mut PeerClientRecv,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
) -> Result<Response<()>, PeerRuntimeError> {
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            recv.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = recv.recv_response() => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            recv.cancel();
        }
        result
    } else {
        recv.recv_response().await.map_err(Into::into)
    }
}

/// Receive one response body chunk.  `deadline` replaces the transport idle
/// timeout when the caller's own absolute bound applies (an ingress waiting
/// on a parked owner response).
pub(super) async fn recv_client_chunk(
    recv: &mut PeerClientRecv,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
    deadline: Option<tokio::time::Instant>,
) -> Result<Option<ReceivedChunk>, PeerRuntimeError> {
    let receive = async {
        match deadline {
            Some(deadline) => recv.recv_owned_chunk_until(deadline).await,
            None => recv.recv_owned_chunk().await,
        }
    };
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            drop(receive);
            recv.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = receive => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            recv.cancel();
        }
        result
    } else {
        receive.await.map_err(Into::into)
    }
}

/// Receive one request body chunk.  `deadline` replaces the transport idle
/// timeout when the caller's own absolute bound applies (a parked response).
pub(super) async fn recv_server_chunk(
    recv: &mut PeerServerRecv,
    admission_cancellation: Option<&PeerAdmissionCancellation>,
    deadline: Option<tokio::time::Instant>,
) -> Result<Option<ReceivedChunk>, PeerRuntimeError> {
    let receive = async {
        match deadline {
            Some(deadline) => recv.recv_owned_chunk_until(deadline).await,
            None => recv.recv_owned_chunk().await,
        }
    };
    if let Some(admission_cancellation) = admission_cancellation {
        if admission_cancellation.is_cancelled() {
            drop(receive);
            recv.cancel();
            return Err(admission_cancellation_error(Some(admission_cancellation)));
        }
        let result = tokio::select! {
            biased;
            _ = admission_cancellation.cancelled() => {
                Err(admission_cancellation_error(Some(admission_cancellation)))
            },
            result = receive => {
                attribute_admission_failure(result.map_err(Into::into), admission_cancellation)
            }
        };
        if matches!(
            result,
            Err(PeerRuntimeError::Closed | PeerRuntimeError::MembershipExpired)
        ) {
            recv.cancel();
        }
        result
    } else {
        receive.await.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use mesh_http::BodyBudget;
    use tunnel_cluster::peer_frame::{ConnectionBudget, TotalBytes};

    use super::*;

    #[tokio::test]
    async fn cancelled_decode_keeps_the_unread_tail_and_its_transport_charge() {
        let sender = ConnectionBudget::new().open_stream().unwrap();
        let frame = |body: &[u8]| {
            sender
                .encode_parts(PeerRecordKind::ConsumerChunk, &[body])
                .unwrap()
                .wire()
        };
        let first = frame(b"first");
        let second = frame(b"other");
        let limit = TotalBytes::new(first.len());
        let stream = ConnectionBudget::within(&limit).open_stream().unwrap();
        let mut decoder = PeerRecordDecoder::new(stream);
        let input = Bytes::from([first.as_ref(), second.as_ref()].concat());
        let len = input.len();
        let transport = BodyBudget::new(Default::default(), len, len, len);
        let mut unread = Some(Unread::from(transport.receive_owned(input).unwrap()));
        let deadline = TokioInstant::now() + Duration::from_secs(5);
        let held = decode_when_room(&mut decoder, &mut unread, deadline, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(held.body(), b"first");
        assert_eq!(limit.held(), len / 2);
        {
            let stalled = decode_when_room(&mut decoder, &mut unread, deadline, None);
            tokio::pin!(stalled);
            assert!(futures_util::poll!(stalled).is_pending());
        }
        assert_eq!(transport.stream_bytes(), len);
        assert_eq!(transport.connection_bytes(), len);
        assert_eq!(limit.held(), len / 2);
        drop(held);
        let tail = decode_when_room(&mut decoder, &mut unread, deadline, None)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tail.body(), b"other");
        assert!(unread.is_none());
        assert_eq!(transport.connection_bytes(), 0);
        assert_eq!(transport.stream_bytes(), 0);
        assert_eq!(limit.held(), len / 2);
        drop(tail);
        assert_eq!(limit.held(), 0);
        decoder.finish().unwrap();
    }
}
