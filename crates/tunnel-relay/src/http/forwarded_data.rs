//! The two pumps of a forwarded device data stream: from the device's socket
//! to the peer that owns the session, and at that owner.
//!
//! Each pump runs its two directions side by side (task row MPATH-10). A
//! direction that waits for room does not keep the other from reading.
//! Otherwise two relays that both have a full window each wait for the other
//! to read, until a time limit ends the carrier.

use std::sync::atomic::{AtomicBool, Ordering};

use axum::extract::ws::Message;
use futures_util::{SinkExt as _, StreamExt as _};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;
use tunnel_cluster::peer_frame::PeerRecordKind;
use uuid::Uuid;

use super::{
    PeerTransportDiagnosticOutcome, PeerTransportDiagnosticRole, data_keepalive_ticker, masque,
    peer_keepalive_ticker, peer_transport_diagnostic_outcome, warm,
};
use crate::{
    actor::{DataOutbound, DataRegistration, RelayHandle},
    peer_runtime::{
        InboundPeerRecv, InboundPeerSend, PeerExchangeRecv, PeerExchangeSend, PeerRuntimeError,
    },
};

/// Answers to Pings and Keepalives that wait for the other direction's
/// writer. One that finds this full is dropped; those before it still go.
const ANSWERS: usize = 8;

/// Forward a device's data socket to the owner's peer stream until either
/// ends.
pub(super) async fn pump_ingress(
    socket: masque::DeviceSocket,
    send: &mut PeerExchangeSend,
    recv: &mut PeerExchangeRecv,
) -> Result<(), PeerRuntimeError> {
    let (mut to_device, mut from_device) = socket.split();
    let (pong, mut pongs) = mpsc::channel(ANSWERS);
    // The device's Ping and Pong stop here, so an idle forwarded data socket
    // would put nothing on the peer stream and the owner's read would reach
    // the peer idle bound.  One empty Keepalive record per tick is this
    // side's proof of life; the owner answers each with one of its own, which
    // is the owner's.  The bound itself is unchanged: a side that hears
    // nothing at all for `peer_idle_timeout` still resets the stream.
    let peer_idle_timeout = recv.idle_timeout();
    // What ends the direction to the owner: the device, or the peer stream.
    enum End {
        Device(Result<(), PeerRuntimeError>),
        Peer(PeerRuntimeError),
    }
    let to_owner = async {
        let mut keepalives = peer_keepalive_ticker(peer_idle_timeout);
        loop {
            // Each send is bounded by the record send budget, so a stalled
            // owner ends this carrier instead of parking the pump.
            tokio::select! {
                _ = keepalives.tick() => {
                    if let Err(error) = send.send_message(PeerRecordKind::Keepalive, &[]).await {
                        return End::Peer(error);
                    }
                }
                inbound = from_device.next() => {
                    match inbound {
                        Some(Ok(Message::Binary(bytes)))
                            if bytes.len() <= tunnel_protocol::frame::MAX_FRAME_LEN =>
                        {
                            const KIND: PeerRecordKind = PeerRecordKind::CompleteDeviceData;
                            if let Err(error) = send.send_message(KIND, &bytes).await {
                                return End::Peer(error);
                            }
                        }
                        Some(Ok(Message::Ping(payload))) => { let _ = pong.try_send(payload); }
                        Some(Ok(Message::Pong(_))) => {}
                        Some(Err(())) => return End::Device(Err(PeerRuntimeError::Closed)),
                        Some(Ok(_)) | None => return End::Device(Ok(())),
                    }
                }
            }
        }
    };
    // The owner gives up on this stream when nothing of it is taken for that
    // long, so a device that takes nothing is not worth waiting for either.
    let write_limit = peer_idle_timeout;
    // The device's side is over, so its writer stops between two messages.
    let device_ended = CancellationToken::new();
    // `false` beside the result: a message to the device was given up,
    // perhaps half way, so nothing may follow it.
    let to_device_pump = async {
        // E1-10: keep an idle data socket alive through a proxy's idle timeout.
        let mut pings = data_keepalive_ticker();
        let mut last_peer_inbound = Instant::now();
        loop {
            // One absolute deadline until an owner record arrives: a tick or a
            // device frame must not restart the owner's idle bound.
            let peer_deadline = last_peer_inbound + peer_idle_timeout;
            let message = tokio::select! {
                () = device_ended.cancelled() => return (Ok(()), true),
                _ = pings.tick() => Message::Ping(Default::default()),
                Some(payload) = pongs.recv() => Message::Pong(payload),
                remote = recv.recv_message_until(peer_deadline) => {
                    let record = match remote {
                        Ok(Some(record)) => record,
                        Ok(None) => return (Ok(()), true),
                        Err(error) => return (Err(error), true),
                    };
                    last_peer_inbound = Instant::now();
                    match record.kind() {
                        PeerRecordKind::CompleteDeviceData => {
                            Message::Binary(record.body().to_vec().into())
                        }
                        // The owner's answer: it refreshed the deadline above and
                        // is never answered, so keepalives cannot echo.
                        PeerRecordKind::Keepalive => continue,
                        _ => return (Ok(()), true),
                    }
                }
            };
            match timeout(write_limit, to_device.send(message)).await {
                Ok(Ok(())) => {}
                Ok(Err(())) | Err(_) => return (Ok(()), false),
            }
        }
    };
    let (result, whole) = {
        tokio::pin!(to_device_pump);
        let first = tokio::select! {
            ended = &mut to_device_pump => Err(ended),
            ended = to_owner => Ok(ended),
        };
        send.cancel();
        match first {
            Err(ended) => ended,
            Ok(End::Device(result)) => {
                device_ended.cancel();
                (result, to_device_pump.await.1)
            }
            // Only the way to the owner is known to be shut. An owner that
            // stops has already sent what is still on its way to the device;
            // one that ended the session has reset that way too, and this
            // read finds it.
            Ok(End::Peer(error)) => {
                let (result, whole) = to_device_pump.await;
                (result.and(Err(error)), whole)
            }
        }
    };
    recv.cancel();
    // A reset is also how the owner ends a session that is revoked, and this
    // relay may notice it in a write first. Either way the device gets a
    // close and not a cut, unless a message was given up.
    if whole {
        let close = async { to_device.send(Message::Close(None)).await.is_ok() };
        let _ = warm::within_limit(close).await;
    }
    result
}

/// Move the owner's queue and the ingress's records for one carrier until
/// either ends or the session does. After an `Ok` the response stream is at a
/// record boundary, unless the session has ended.
pub(super) async fn pump_owner(
    handle: &RelayHandle,
    device_id: Uuid,
    registration: &mut DataRegistration,
    send: &mut InboundPeerSend,
    recv: &mut InboundPeerRecv,
) -> Result<(), PeerRuntimeError> {
    let carrier = &registration.carrier;
    let outbound = &mut registration.rx;
    let (session_ended, draining) = (&registration.ended, &registration.draining);
    let observe = |role, outcome| {
        handle.record_peer_transport_diagnostic(device_id, carrier, role, outcome);
    };
    let (answer, mut answers) = mpsc::channel(ANSWERS);
    let peer_idle_timeout = recv.idle_timeout();
    let from_ingress = async {
        const ROLE: PeerTransportDiagnosticRole = PeerTransportDiagnosticRole::IngressReceive;
        let mut last_peer_inbound = Instant::now();
        loop {
            // One absolute deadline until an ingress record arrives: owner
            // output must not restart the ingress's idle bound.
            let read = recv.recv_message_until(last_peer_inbound + peer_idle_timeout);
            let read = tokio::select! {
                biased;
                // A planned stop: what is queued still goes, and nothing that
                // the ingress says or does not say may cut it short.
                () = draining.cancelled() => std::future::pending().await,
                read = read => read,
            };
            // Both can be ready at once.
            if draining.is_cancelled() {
                continue;
            }
            let record = match read {
                Ok(Some(record)) => record,
                Ok(None) => {
                    observe(ROLE, PeerTransportDiagnosticOutcome::Closed);
                    return Ok(());
                }
                Err(error) => {
                    observe(ROLE, peer_transport_diagnostic_outcome(&error));
                    return Err(error);
                }
            };
            last_peer_inbound = Instant::now();
            match record.kind() {
                // Refused only by a relay that is stopping. The end of the
                // queue or of the session ends the pump, not a late ACK, and
                // nothing more is read.
                PeerRecordKind::CompleteDeviceData => {
                    let taken = handle.inbound_data(carrier.clone(), record.body());
                    if taken.await.is_err() {
                        return std::future::pending().await;
                    }
                }
                // The ingress's proof of life while its device is idle.  It is
                // not device data: it never reaches the actor.  Answer one for
                // one, so the ingress's own idle bound on this stream is
                // refreshed, and never send one unprompted.
                PeerRecordKind::Keepalive => {
                    let _ = answer.try_send(());
                }
                PeerRecordKind::Close => {
                    observe(ROLE, PeerTransportDiagnosticOutcome::Closed);
                    return Ok(());
                }
                _ => {
                    observe(ROLE, PeerTransportDiagnosticOutcome::ProtocolError);
                    return Ok(());
                }
            }
        }
    };
    let sending = AtomicBool::new(false);
    let to_ingress = async {
        loop {
            let sent = tokio::select! {
                Some(()) = answers.recv() => {
                    sending.store(true, Ordering::Relaxed);
                    send.send_message(PeerRecordKind::Keepalive, &[]).await
                }
                // Nothing that was queued counts once the session has ended, a
                // barrier included. Both can be ready at once.
                item = outbound.recv() => match item {
                    _ if session_ended.is_cancelled() => return Ok(()),
                    Some(DataOutbound::Binary(mut bytes)) => {
                        sending.store(true, Ordering::Relaxed);
                        let sent = send
                            .send_message(PeerRecordKind::CompleteDeviceData, bytes.as_slice())
                            .await;
                        bytes.release();
                        sent
                    }
                    Some(DataOutbound::Barrier(done)) => {
                        handle.complete_writer_barrier(carrier, done);
                        continue;
                    }
                    Some(DataOutbound::Close) | None => return Ok(()),
                },
            };
            if let Err(error) = sent {
                observe(
                    PeerTransportDiagnosticRole::OwnerSend,
                    peer_transport_diagnostic_outcome(&error),
                );
                return Err(error);
            }
            sending.store(false, Ordering::Relaxed);
        }
    };
    let ended: Result<(), PeerRuntimeError> = tokio::select! {
        biased;
        // A write that is blocked, perhaps half way, is dropped. That resets
        // this stream and no other of the link.
        () = session_ended.cancelled() => return Ok(()),
        ended = from_ingress => ended,
        ended = to_ingress => ended,
    };
    // The ingress ended its side while a record was on its way to it. What is
    // left of that record will never be sent, so the stream has no clean end.
    if ended.is_ok() && sending.load(Ordering::Relaxed) {
        return Err(PeerRuntimeError::Closed);
    }
    ended
}
