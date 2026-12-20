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
use futures_util::{SinkExt, Stream};

use super::{
    DeviceAuthentication, DeviceSocketAdmission, HttpState, MAX_CONTROL_BYTES, cluster_is_ready,
    handle_control_ingress, handle_data_ingress,
};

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

/// Build the relay-side MASQUE handler with the same state and admission
/// semaphore used by the device WebSocket router.
pub(super) fn handler(state: HttpState) -> tunnel_masque::Handler {
    let handler: tunnel_masque::Handler = Arc::new(
        move |incoming: tunnel_masque::Incoming| -> Pin<Box<dyn Future<Output = ()> + Send>> {
            let state = state.clone();
            Box::pin(async move {
                handle_incoming(incoming, state).await;
            })
        },
    );
    handler
}

async fn handle_incoming(incoming: tunnel_masque::Incoming, state: HttpState) {
    // Match the device WebSocket middleware: readiness is checked before
    // accepting the carrier and before the data ticket can be consumed.
    if !cluster_is_ready(&state) {
        let _ = incoming.reject(503).await;
        return;
    }

    // `Incoming` is produced only after mTLS, but keep the role check at this
    // boundary as a defense-in-depth policy check.  Peer certificates must
    // never consume device socket capacity.
    let identity = incoming.identity().clone();
    if !identity.role().is_device() {
        let _ = incoming.reject(401).await;
        return;
    }

    let ticket = incoming.ticket().map(str::to_owned);
    let (role, max_message) = match incoming.role() {
        tunnel_masque::Role::Control => {
            (tunnel_masque::Role::Control, state.limits.max_control_bytes)
        }
        tunnel_masque::Role::Data => {
            let Some(ticket) = ticket.as_deref() else {
                let _ = incoming.reject(401).await;
                return;
            };
            if ticket.is_empty() || ticket.len() > MAX_CONTROL_BYTES.saturating_sub(7) {
                let _ = incoming.reject(401).await;
                return;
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
            return;
        }
    };

    let socket = match incoming.accept(max_message).await {
        Ok(socket) => socket,
        Err(error) => {
            tracing::debug!(?error, "MASQUE device socket acceptance failed");
            return;
        }
    };

    // The permit is held for the complete local/remote session, not merely
    // through acceptance.  Destructuring also makes it impossible to
    // accidentally discard the permit before the pump starts.
    let DeviceSocketAdmission::Tls(_, permit) = admission else {
        unreachable!("MASQUE ingress uses the mTLS admission profile")
    };
    let _permit = permit;
    let socket = DeviceSocket::Masque(socket);
    match role {
        tunnel_masque::Role::Control => handle_control_ingress(socket, identity, state).await,
        tunnel_masque::Role::Data => {
            let Some(ticket) = ticket else { return };
            handle_data_ingress(socket, identity, ticket, state).await;
        }
    }
}
