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
use tokio::{sync::mpsc, time::Instant};
use tunnel_cluster::peer_frame::PeerRecordKind;
use uuid::Uuid;

use super::{
    PeerTransportDiagnosticOutcome, PeerTransportDiagnosticRole, data_keepalive_ticker, masque,
    peer_keepalive_ticker, peer_transport_diagnostic_outcome,
};
use crate::{
    actor::{CarrierKey, DataOutbound, RelayHandle},
    peer_runtime::{
        InboundPeerRecv, InboundPeerSend, PeerExchangeRecv, PeerExchangeSend, PeerRuntimeError,
    },
};

/// Answers to Pings and Keepalives that wait for the other direction's
/// writer. One that finds this full is dropped; those before it still go.
const ANSWERS: usize = 8;

/// Forward a device's data socket to the owner's peer stream until either
/// ends. An `Err` leaves both peer halves to their drop.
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
    let to_owner = async {
        let mut keepalives = peer_keepalive_ticker(peer_idle_timeout);
        loop {
            // Each send is bounded by the record send budget, so a stalled
            // owner ends this carrier instead of parking the pump.
            tokio::select! {
                _ = keepalives.tick() => {
                    send.send_message(PeerRecordKind::Keepalive, &[]).await?;
                }
                inbound = from_device.next() => {
                    let Some(inbound) = inbound else { return Ok(()); };
                    match inbound.map_err(|()| PeerRuntimeError::Closed)? {
                        Message::Binary(bytes)
                            if bytes.len() <= tunnel_protocol::frame::MAX_FRAME_LEN =>
                        {
                            send.send_message(PeerRecordKind::CompleteDeviceData, &bytes).await?;
                        }
                        Message::Ping(payload) => { let _ = pong.try_send(payload); }
                        Message::Pong(_) => {}
                        _ => return Ok(()),
                    }
                }
            }
        }
    };
    let to_device_pump = async {
        // E1-10: keep an idle data socket alive through a proxy's idle timeout.
        let mut pings = data_keepalive_ticker();
        let mut last_peer_inbound = Instant::now();
        loop {
            // One absolute deadline until an owner record arrives: a tick or a
            // device frame must not restart the owner's idle bound.
            let peer_deadline = last_peer_inbound + peer_idle_timeout;
            let message = tokio::select! {
                _ = pings.tick() => Message::Ping(Default::default()),
                Some(payload) = pongs.recv() => Message::Pong(payload),
                remote = recv.recv_message_until(peer_deadline) => {
                    let Some(record) = remote? else { return Ok(()); };
                    last_peer_inbound = Instant::now();
                    match record.kind() {
                        PeerRecordKind::CompleteDeviceData => {
                            Message::Binary(record.body().to_vec().into())
                        }
                        // The owner's answer: it refreshed the deadline above and
                        // is never answered, so keepalives cannot echo.
                        PeerRecordKind::Keepalive => continue,
                        _ => return Ok(()),
                    }
                }
            };
            if to_device.send(message).await.is_err() {
                return Ok(());
            }
        }
    };
    let ended: Result<(), PeerRuntimeError> = tokio::select! {
        ended = to_owner => ended,
        ended = to_device_pump => ended,
    };
    ended?;
    send.cancel();
    recv.cancel();
    let _ = to_device.send(Message::Close(None)).await;
    Ok(())
}

/// Move the owner's queue and the ingress's records for one carrier until
/// either ends. After an `Ok` the response stream is at a record boundary.
pub(super) async fn pump_owner(
    handle: &RelayHandle,
    device_id: Uuid,
    carrier: &CarrierKey,
    outbound: &mut mpsc::Receiver<DataOutbound>,
    send: &mut InboundPeerSend,
    recv: &mut InboundPeerRecv,
) -> Result<(), PeerRuntimeError> {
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
            let record = match recv
                .recv_message_until(last_peer_inbound + peer_idle_timeout)
                .await
            {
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
                PeerRecordKind::CompleteDeviceData => handle
                    .inbound_data(carrier.clone(), record.body())
                    .await
                    .map_err(|_| PeerRuntimeError::Closed)?,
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
                item = outbound.recv() => match item {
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
