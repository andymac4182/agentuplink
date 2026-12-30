//! MASQUE ingress for authenticated device sockets.
//!
//! MASQUE is an alternate carrier for the existing device control and data
//! pumps.  It does not add a proxy or a second device protocol: after the
//! bounded acceptance below, messages are converted to the same Axum WebSocket
//! message type used by the existing local and remote ingress paths.

use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use axum::extract::ws::{CloseFrame, Message, WebSocket};
use futures_util::{Sink, SinkExt, Stream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_util::sync::CancellationToken;
use tunnel_masque::WindowProfile;

#[cfg(test)]
mod batch_tests;
mod duplex;

use crate::actor::{DataOutbound, QueuedBytes};

use super::{
    DeviceAuthentication, DeviceSocketAdmission, HttpState, MAX_CONTROL_BYTES, RelayHandle,
    TaskClosureCause, cluster_is_ready, handle_control_ingress, handle_data_ingress,
};

/// When a batch of queued frames is written: what one TLS record holds.
pub(super) use tunnel_protocol::WRITE_BATCH_BYTES;

/// A device carrier after its authentication profile has been selected.
///
/// The WebSocket path still performs key proof before constructing this value.
/// MASQUE's `Incoming` has already completed mTLS verification, so its accepted
/// socket can enter the same pumps directly.  Keeping this enum limited to the
/// two device carriers makes the consumer WebSocket routes independent of the
/// adaptation.
pub(super) enum DeviceSocket {
    WebSocket(Box<WebSocket>),
    Masque(tunnel_masque::Socket),
}

impl DeviceSocket {
    /// Send one device message, converting only the carrier representation.
    pub(super) async fn send(&mut self, message: Message) -> bool {
        match self {
            Self::WebSocket(socket) => socket.send(message).await.is_ok(),
            Self::Masque(socket) => socket.send(to_masque_message(message)).await.is_ok(),
        }
    }

    /// A flow-controlled data send must leave the inbound direction live.
    /// Control and forwarded pumps use their own delivery rules.
    pub(super) async fn send_data(
        &mut self,
        message: Message,
        carrier: &Arc<crate::actor::CarrierKey>,
        handle: &RelayHandle,
    ) -> Result<(), TaskClosureCause> {
        match self {
            Self::WebSocket(socket) => socket
                .send(message)
                .await
                .map_err(|_| TaskClosureCause::WriteFailed),
            Self::Masque(socket) => {
                duplex::send_with_reads(socket, to_masque_message(message), |bytes| {
                    handoff_local_data(handle, carrier, bytes)
                })
                .await
            }
        }
    }

    /// What a WebSocket has ready behind the frame it just gave, without
    /// waiting for more. `Some(None)` is the socket's end.
    ///
    /// Never anything from MASQUE: a write there hands on what it reads in
    /// the meantime ([`Self::send_data`]), so the caller may hold nothing
    /// back that would have to go first.
    pub(super) async fn ready_frame(&mut self) -> Option<Option<Result<Message, ()>>> {
        if matches!(self, Self::Masque(_)) {
            return None;
        }
        std::future::poll_fn(|context| {
            Poll::Ready(match Pin::new(&mut *self).poll_next(context) {
                Poll::Ready(message) => Some(message),
                Poll::Pending => None,
            })
        })
        .await
    }

    /// Send a queued frame, and with it what is queued behind it, up to about
    /// one TLS record: many small frames then cost one write instead of one
    /// each. It takes only what is there already, so a lone frame never
    /// waits. The item that ended the batch, a barrier or the close, comes
    /// back for the caller to handle, because it must follow the write.
    ///
    /// MASQUE keeps one frame for each flush, as [`duplex`] needs it.
    pub(super) async fn send_queued(
        &mut self,
        first: QueuedBytes,
        queue: &mut mpsc::Receiver<DataOutbound>,
        ended: &CancellationToken,
        carrier: &Arc<crate::actor::CarrierKey>,
        handle: &RelayHandle,
    ) -> Result<Option<DataOutbound>, TaskClosureCause> {
        match self {
            Self::WebSocket(socket) => write_batch(&mut **socket, first, queue, ended).await,
            Self::Masque(_) => {
                let (bytes, _charge) = first.into_parts();
                self.send_data(Message::Binary(bytes.into()), carrier, handle)
                    .await?;
                Ok(None)
            }
        }
    }

    /// Send one message and read while the write waits. `receive` gets every
    /// binary message that arrives in the meantime.
    pub(super) async fn send_with_reads<F: Future<Output = ()>>(
        &mut self,
        message: Message,
        receive: impl FnMut(bytes::Bytes) -> F,
    ) -> Result<(), TaskClosureCause> {
        let message = to_masque_message(message);
        match self {
            Self::WebSocket(socket) => {
                duplex::send_with_reads(&mut Converted(socket), message, receive).await
            }
            Self::Masque(socket) => duplex::send_with_reads(socket, message, receive).await,
        }
    }
}

// Take one reference only when the blocked send encounters a data frame.
// The actor can hold it beyond this send, including while the queue is full.
async fn handoff_local_data(
    handle: &RelayHandle,
    carrier: &Arc<crate::actor::CarrierKey>,
    bytes: bytes::Bytes,
) {
    let _ = handle.inbound_data(Arc::clone(carrier), bytes).await;
}

/// See [`DeviceSocket::send_queued`].
async fn write_batch<S: Sink<Message> + Unpin>(
    socket: &mut S,
    first: QueuedBytes,
    queue: &mut mpsc::Receiver<DataOutbound>,
    ended: &CancellationToken,
) -> Result<Option<DataOutbound>, TaskClosureCause> {
    let failed = |_| TaskClosureCause::WriteFailed;
    let (bytes, _charge) = first.into_parts();
    let mut size = bytes.len();
    // Each frame counts as queued through the flush. DATA followed by
    // FIN needs just one more charge, so allocate only for longer batches.
    let mut further_charges = Vec::new();
    let mut second_charge = None;
    let mut after = None;
    socket
        .feed(Message::Binary(bytes.into()))
        .await
        .map_err(failed)?;
    while size < WRITE_BATCH_BYTES && !ended.is_cancelled() {
        match queue.try_recv() {
            Ok(DataOutbound::Binary(next)) => {
                let (bytes, charge) = next.into_parts();
                size += bytes.len();
                if second_charge.is_none() {
                    second_charge = Some(charge);
                } else {
                    further_charges.push(charge);
                }
                socket
                    .feed(Message::Binary(bytes.into()))
                    .await
                    .map_err(failed)?;
            }
            Ok(item) => {
                after = Some(item);
                break;
            }
            Err(_) => break,
        }
    }
    if ended.is_cancelled() {
        // What was fed and not written yet must not go out. The caller gives
        // this write up and drops the socket with its buffer.
        return std::future::pending().await;
    }
    socket.flush().await.map_err(failed)?;
    Ok(after)
}

/// A WebSocket with the message type that [`duplex`] uses.
struct Converted<'a>(&'a mut WebSocket);

impl Stream for Converted<'_> {
    type Item = Result<tunnel_masque::Message, axum::Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut *self.0)
            .poll_next(cx)
            .map(|item| item.map(|message| message.map(to_masque_message)))
    }
}

impl Sink<tunnel_masque::Message> for Converted<'_> {
    type Error = axum::Error;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut *self.0).poll_ready(cx)
    }

    fn start_send(
        mut self: Pin<&mut Self>,
        message: tunnel_masque::Message,
    ) -> Result<(), Self::Error> {
        Pin::new(&mut *self.0).start_send(from_masque_message(message))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut *self.0).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut *self.0).poll_close(cx)
    }
}

impl Stream for DeviceSocket {
    type Item = Result<Message, ()>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match self.as_mut().get_mut() {
            Self::WebSocket(socket) => Pin::new(socket)
                .poll_next(cx)
                .map(|message| message.map(|message| message.map_err(|_| ()))),
            Self::Masque(socket) => Pin::new(socket).poll_next(cx).map(|message| {
                message.map(|message| message.map(from_masque_message).map_err(|_| ()))
            }),
        }
    }
}

/// So that a pump can split the socket and use its two directions at once.
impl Sink<Message> for DeviceSocket {
    type Error = ();

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), ()>> {
        match &mut *self {
            Self::WebSocket(socket) => Pin::new(socket).poll_ready(cx).map_err(|_| ()),
            Self::Masque(socket) => Pin::new(socket).poll_ready(cx).map_err(|_| ()),
        }
    }

    fn start_send(mut self: Pin<&mut Self>, message: Message) -> Result<(), ()> {
        match &mut *self {
            Self::WebSocket(socket) => Pin::new(socket).start_send(message).map_err(|_| ()),
            Self::Masque(socket) => Pin::new(socket)
                .start_send(to_masque_message(message))
                .map_err(|_| ()),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), ()>> {
        match &mut *self {
            Self::WebSocket(socket) => Pin::new(socket).poll_flush(cx).map_err(|_| ()),
            Self::Masque(socket) => Pin::new(socket).poll_flush(cx).map_err(|_| ()),
        }
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), ()>> {
        match &mut *self {
            Self::WebSocket(socket) => Pin::new(socket).poll_close(cx).map_err(|_| ()),
            Self::Masque(socket) => Pin::new(socket).poll_close(cx).map_err(|_| ()),
        }
    }
}

fn to_masque_message(message: Message) -> tunnel_masque::Message {
    match message {
        Message::Text(text) => tunnel_masque::Message::Text(text.to_string()),
        Message::Binary(bytes) => tunnel_masque::Message::Binary(bytes),
        Message::Ping(bytes) => tunnel_masque::Message::Ping(bytes),
        Message::Pong(bytes) => tunnel_masque::Message::Pong(bytes),
        Message::Close(frame) => {
            tunnel_masque::Message::Close(frame.map(|frame| (frame.code, frame.reason.to_string())))
        }
    }
}

fn from_masque_message(message: tunnel_masque::Message) -> Message {
    match message {
        tunnel_masque::Message::Text(text) => Message::Text(text.into()),
        tunnel_masque::Message::Binary(bytes) => Message::Binary(bytes),
        tunnel_masque::Message::Ping(bytes) => Message::Ping(bytes),
        tunnel_masque::Message::Pong(bytes) => Message::Pong(bytes),
        tunnel_masque::Message::Close(frame) => {
            Message::Close(frame.map(|(code, reason)| CloseFrame {
                code,
                reason: reason.into(),
            }))
        }
    }
}

// A direct listener can serve thousands of idle exits. Do not grant each
// connection a separate 32 MiB receive window. Charge the whole large
// allowance, including temporary replacements, against one pool shared by
// H2 and H3. This bounds the additional transport credit per direction.
// The application queues and active stream limits remain independent.
const LARGE_CREDIT_KIB: usize = 512 * 1024;

fn reserve_large_window(
    pool: Option<&Arc<Semaphore>>,
    requested: bool,
    role: tunnel_masque::Role,
) -> Option<OwnedSemaphorePermit> {
    if !requested {
        return None;
    }
    let kib = WindowProfile::Large.connection_window(role).div_ceil(1024);
    Arc::clone(pool?)
        .try_acquire_many_owned(u32::try_from(kib).ok()?)
        .ok()
}

/// Build the relay-side MASQUE handler with the same state and admission
/// semaphore used by the device WebSocket router.
pub(super) fn handler(state: HttpState) -> tunnel_masque::Handler {
    let pool = state
        .limits
        .http_window_large_pool
        .then(|| Arc::new(Semaphore::new(LARGE_CREDIT_KIB)));
    let handler: tunnel_masque::Handler = Arc::new(
        move |incoming: tunnel_masque::Incoming| -> Pin<Box<dyn Future<Output = ()> + Send>> {
            let state = state.clone();
            let pool = pool.clone();
            Box::pin(super::run_device_socket(handle_incoming(
                incoming, state, pool,
            )))
        },
    );
    handler
}

async fn handle_incoming(
    incoming: tunnel_masque::Incoming,
    state: HttpState,
    pool: Option<Arc<Semaphore>>,
) -> Option<(super::DeviceSocketTask, Option<OwnedSemaphorePermit>)> {
    // Match the device WebSocket middleware: readiness is checked before
    // accepting the carrier and before the data ticket can be consumed.
    if !cluster_is_ready(&state) {
        let _ = incoming.reject(503).await;
        return None;
    }

    // `Incoming` is produced only after mTLS, but keep the role check at this
    // boundary as a defense-in-depth policy check.  Peer certificates must
    // never consume device socket capacity.
    let identity = incoming.identity().clone();
    if !identity.role().is_device() {
        let _ = incoming.reject(401).await;
        return None;
    }

    let ticket = incoming.ticket().map(str::to_owned);
    let (role, max_message) = match incoming.role() {
        tunnel_masque::Role::Control => {
            (tunnel_masque::Role::Control, state.limits.max_control_bytes)
        }
        tunnel_masque::Role::Data => {
            let Some(ticket) = ticket.as_deref() else {
                let _ = incoming.reject(401).await;
                return None;
            };
            if ticket.is_empty() || ticket.len() > MAX_CONTROL_BYTES.saturating_sub(7) {
                let _ = incoming.reject(401).await;
                return None;
            }
            (tunnel_masque::Role::Data, tunnel_protocol::MAX_FRAME_LEN)
        }
    };

    // This is deliberately a non-waiting reservation.  A saturated device
    // budget is refused before `accept`, just like the WebSocket route's 429;
    // no ticket has reached the actor at this point.
    let socket_role = match role {
        tunnel_masque::Role::Control => super::DeviceProofRole::Control,
        tunnel_masque::Role::Data => super::DeviceProofRole::Data,
    };
    let admission = match DeviceSocketAdmission::reserve(
        &state,
        DeviceAuthentication::Tls(identity.clone()),
        socket_role,
    ) {
        Ok(admission) => admission,
        Err(_) => {
            let _ = incoming.reject(429).await;
            return None;
        }
    };

    // Queue no extra work and never fail a rotation just because the
    // enhanced credit is in use. A standard CONNECT needs no extra permit.
    // Hold this permit until the ingress pump exits, including cancellation.
    let credit = reserve_large_window(pool.as_ref(), incoming.requests_large_windows(), role);
    let profile = if credit.is_some() {
        WindowProfile::Large
    } else {
        WindowProfile::Standard
    };
    // The permit is held until the connection is closed, not merely through
    // acceptance or until the session ends.  Destructuring makes it impossible
    // to discard it by accident.
    let DeviceSocketAdmission::Tls(_, permit) = admission else {
        unreachable!("MASQUE ingress uses the mTLS admission profile")
    };
    let incoming = incoming.hold(Box::new(permit));
    let accepted = Box::pin(incoming.accept_with_profile(max_message, profile)).await;
    let socket = match accepted {
        Ok(socket) => socket,
        Err(error) => {
            tracing::debug!(?error, "MASQUE device socket acceptance failed");
            return None;
        }
    };

    let socket = DeviceSocket::Masque(socket);
    match role {
        tunnel_masque::Role::Control => {
            Box::pin(handle_control_ingress(socket, identity, state)).await
        }
        tunnel_masque::Role::Data => {
            Box::pin(handle_data_ingress(socket, identity, ticket?, state)).await
        }
    }
    .map(|task| (task, credit))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tunnel_masque::Role;

    #[test]
    fn only_opted_in_carriers_charge_the_shared_window_budget() {
        let pool = Arc::new(Semaphore::new(33 * 1024));
        assert!(reserve_large_window(None, true, Role::Data).is_none());
        assert!(reserve_large_window(Some(&pool), false, Role::Data).is_none());
        assert_eq!(pool.available_permits(), 33 * 1024);
        let control = reserve_large_window(Some(&pool), true, Role::Control).unwrap();
        assert_eq!(pool.available_permits(), 32 * 1024);
        let data = reserve_large_window(Some(&pool), true, Role::Data).unwrap();
        assert_eq!(pool.available_permits(), 0);
        assert!(reserve_large_window(Some(&pool), true, Role::Data).is_none());
        drop(control);
        assert!(reserve_large_window(Some(&pool), true, Role::Data).is_none());
        drop(data);
        assert_eq!(pool.available_permits(), 33 * 1024);
    }
}
