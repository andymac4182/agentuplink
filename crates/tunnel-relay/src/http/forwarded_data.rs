//! The two pumps of a forwarded device data stream: from the device's socket
//! to the peer that owns the session, and at that owner.
//!
//! Each pump runs its two directions side by side (task row MPATH-10). A
//! direction that waits for room does not keep the other from reading.
//! Otherwise two relays that both have a full window each wait for the other
//! to read, until a time limit ends the carrier.

use std::{
    future::poll_fn,
    sync::atomic::{AtomicBool, Ordering},
    task::Poll,
    time::Duration,
};

use axum::extract::ws::Message;
use futures_util::{FutureExt as _, SinkExt as _, StreamExt as _};
use tokio::{
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;
use tunnel_cluster::peer_frame::{PeerRecord, PeerRecordKind};
use tunnel_transport::PeerTransportError;
use uuid::Uuid;

use super::{
    PeerTransportDiagnosticOutcome, PeerTransportDiagnosticRole, PingTicker, data_keepalive_ticker,
    masque, peer_keepalive_ticker, peer_transport_diagnostic_outcome, ping_sent, warm,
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

enum DeviceOutput {
    Write(Message),
    Keepalive,
    End,
}

/// Preserve the fair choice between an owner record, a Ping and a queued
/// Pong. At expiry give a buffered owner record the last word, just as on
/// control. A local heartbeat cannot buy another idle interval.
async fn next_device_output(
    owner: impl Future<Output = Result<Option<PeerRecord>, PeerRuntimeError>>,
    deadline: &mut Instant,
    idle: Duration,
    ended: &CancellationToken,
    pings: &mut PingTicker,
    pongs: &mut mpsc::Receiver<bytes::Bytes>,
) -> Result<DeviceOutput, PeerRuntimeError> {
    tokio::pin!(owner);
    let local = async {
        tokio::select! {
            _ = pings.tick() => Message::Ping(Default::default()),
            Some(payload) = pongs.recv() => Message::Pong(payload),
        }
    };
    let record = tokio::select! {
        () = ended.cancelled() => return Ok(DeviceOutput::End),
        record = &mut owner => record?,
        output = before_expiry(*deadline, local) => match output {
            Some(message) => return Ok(DeviceOutput::Write(message)),
            None => owner.now_or_never().ok_or(PeerTransportError::Timeout)??,
        },
    };
    let Some(record) = record else {
        return Ok(DeviceOutput::End);
    };
    *deadline = Instant::now() + idle;
    Ok(match record.kind() {
        PeerRecordKind::CompleteDeviceData => {
            DeviceOutput::Write(Message::Binary(record.body().to_vec().into()))
        }
        // The owner's answer never causes an echo.
        PeerRecordKind::Keepalive => DeviceOutput::Keepalive,
        _ => DeviceOutput::End,
    })
}

/// Tokio's timeout polls the work first. Check the clock on every poll so
/// a tie cannot take a queued Pong or start or resume a partial write.
async fn before_expiry<T>(deadline: Instant, work: impl Future<Output = T>) -> Option<T> {
    tokio::pin!(work);
    let guarded = poll_fn(|cx| {
        if Instant::now() >= deadline {
            return Poll::Ready(None);
        }
        work.as_mut().poll(cx).map(Some)
    });
    timeout_at(deadline, guarded).await.unwrap_or_default()
}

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
                    ping_sent(&mut keepalives);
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
    let mut peer_deadline = Instant::now() + peer_idle_timeout;
    // The device's side is over, so its writer stops between two messages.
    let device_ended = CancellationToken::new();
    // `false` beside the result: a message to the device was given up,
    // perhaps half way, so nothing may follow it.
    let to_device_pump = async {
        // E1-10: keep an idle data socket alive through a proxy's idle timeout.
        let mut pings = data_keepalive_ticker();
        loop {
            let next = next_device_output(
                recv.recv_message_until(peer_deadline),
                &mut peer_deadline,
                peer_idle_timeout,
                &device_ended,
                &mut pings,
                &mut pongs,
            )
            .await;
            let message = match next {
                Ok(DeviceOutput::Write(message)) => message,
                Ok(DeviceOutput::Keepalive) => continue,
                Ok(DeviceOutput::End) => return (Ok(()), true),
                Err(error) => return (Err(error), true),
            };
            let ping = matches!(message, Message::Ping(_));
            match before_expiry(peer_deadline, to_device.send(message)).await {
                Some(Ok(())) if ping => ping_sent(&mut pings),
                Some(Ok(())) => {}
                Some(Err(())) => return (Ok(()), false),
                None => {
                    return (
                        Err(PeerRuntimeError::Transport(PeerTransportError::Timeout)),
                        false,
                    );
                }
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
    // close unless a message was given up or the idle budget is gone.
    if whole {
        let close = async { to_device.send(Message::Close(None)).await.is_ok() };
        let _ = before_expiry(peer_deadline, warm::within_limit(close)).await;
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

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};

    use tokio::time::{advance, sleep_until};

    use super::super::{DEVICE_CONTROL_PING_INTERVAL as PERIOD, ping_ticker};
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_blocked_forwarded_ping_has_only_the_remaining_peer_budget() {
        let start = Instant::now();
        let idle = Duration::from_secs(9);
        let mut deadline = start + idle;
        // Pin the 9.960 s turn independently of the runtime's round origin.
        let mut pings = ping_ticker(Duration::from_millis(9_960), PERIOD);
        let (_tx, mut pongs) = mpsc::channel(ANSWERS);
        let ended = CancellationToken::new();
        advance(Duration::from_millis(980)).await;
        let inbound = ready(Ok(Some(PeerRecord::keepalive())));
        let next = next_device_output(inbound, &mut deadline, idle, &ended, &mut pings, &mut pongs);
        assert!(matches!(next.await, Ok(DeviceOutput::Keepalive)));
        assert_eq!(deadline, start + Duration::from_millis(9_980));

        let next = next_device_output(
            pending(),
            &mut deadline,
            idle,
            &ended,
            &mut pings,
            &mut pongs,
        );
        assert!(matches!(
            next.await,
            Ok(DeviceOutput::Write(Message::Ping(_)))
        ));
        assert_eq!(deadline - Instant::now(), Duration::from_millis(20));
        assert_eq!(before_expiry(deadline, pending::<()>()).await, None);
        assert_eq!(Instant::now(), start + Duration::from_millis(9_980));
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_precedes_a_tied_ping_pong_and_resumed_write() {
        let mut deadline = Instant::now() + PERIOD;
        let mut pings = data_keepalive_ticker();
        let (tx, mut pongs) = mpsc::channel(ANSWERS);
        let ended = CancellationToken::new();
        let mut finished = false;
        let write = async {
            sleep_until(deadline).await;
            finished = true;
        };
        assert_eq!(before_expiry(deadline, write).await, None);
        assert!(!finished);
        assert_eq!(before_expiry(deadline, ready(7)).await, None);
        tx.try_send(bytes::Bytes::new()).unwrap();
        let next = next_device_output(
            pending(),
            &mut deadline,
            PERIOD,
            &ended,
            &mut pings,
            &mut pongs,
        );
        assert!(matches!(
            next.await,
            Err(PeerRuntimeError::Transport(PeerTransportError::Timeout))
        ));
        assert_eq!(pongs.len(), 1);
        assert_eq!(Instant::now(), deadline);
    }

    #[tokio::test(start_paused = true)]
    async fn a_buffered_owner_record_wins_expiry_and_renews_its_own_write_budget() {
        let mut deadline = Instant::now() + PERIOD;
        let mut pings = data_keepalive_ticker();
        let (tx, mut pongs) = mpsc::channel(ANSWERS);
        let ended = CancellationToken::new();
        advance(PERIOD).await;
        tx.try_send(bytes::Bytes::new()).unwrap();
        let record = PeerRecord::from_slice(PeerRecordKind::CompleteDeviceData, &[7]).unwrap();
        let next = next_device_output(
            ready(Ok(Some(record))),
            &mut deadline,
            PERIOD,
            &ended,
            &mut pings,
            &mut pongs,
        );
        assert!(matches!(
            next.await,
            Ok(DeviceOutput::Write(Message::Binary(_)))
        ));
        assert_eq!(pongs.len(), 1);
        assert_eq!(deadline, Instant::now() + PERIOD);
        assert_eq!(
            before_expiry(deadline, tokio::time::sleep(PERIOD / 2)).await,
            Some(())
        );
        assert_eq!(before_expiry(deadline, pending::<()>()).await, None);
        assert_eq!(Instant::now(), deadline);
    }
}
