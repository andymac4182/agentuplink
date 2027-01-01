//! An opt-in inbound WebSocket route that carries a private peer TCP stream.
//!
//! The host authenticates the trusted proxy hop, and its resolver must select
//! the requested node from the local approved roster. This module then dials
//! only the returned address. WebSocket binary payloads pass through unchanged
//! as bytes on the target's private HTTP/2 listener, where the source and
//! target relays perform their existing mutual TLS and peer authentication.

use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc, time::Duration};

use axum::{
    Router,
    body::Body,
    extract::{FromRequestParts, Request, State, WebSocketUpgrade, ws},
    http::{Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    sync::{OwnedSemaphorePermit, Semaphore},
    time::{Instant, timeout_at},
};
use tokio_util::sync::CancellationToken;

/// The only route this proxy serves.
pub const PEER_TUNNEL_PATH: &str = "/internal/v1/peer/tunnel";

/// The required WebSocket subprotocol.
pub const PEER_TUNNEL_PROTOCOL: &str = "agentuplink-peer.v1";

const MAX_TARGET_ID_BYTES: usize = 128;
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
const MAX_CONNECTIONS: u32 = 64;
const SETUP_TIMEOUT: Duration = Duration::from_secs(5);

type ResolveFuture = Pin<Box<dyn Future<Output = Result<SocketAddr, StatusCode>> + Send>>;
type Authorize = dyn Fn(&http::request::Parts) -> Result<(), StatusCode> + Send + Sync;
type Resolve = dyn Fn(String) -> ResolveFuture + Send + Sync;

/// Host-supplied authorization and approved-node resolution for this route.
///
/// The authorization callback runs against the original request parts before
/// the WebSocket upgrade or node lookup. The asynchronous resolver must use
/// the local approved peer roster and return that node's exact private
/// listener address. No request-controlled address, host or port is accepted.
#[derive(Clone)]
pub struct PeerTunnelOptions {
    authorize: Arc<Authorize>,
    resolve: Arc<Resolve>,
}

impl PeerTunnelOptions {
    /// Build an opt-in route with bounded defaults.
    ///
    /// `authorize` must reject requests that did not arrive through the
    /// trusted proxy hop. `resolve` must return a private address only for a
    /// node in the host's current approved local roster.
    pub fn new<A, R, F>(authorize: A, resolve: R) -> Self
    where
        A: Fn(&http::request::Parts) -> Result<(), StatusCode> + Send + Sync + 'static,
        R: Fn(String) -> F + Send + Sync + 'static,
        F: Future<Output = Result<SocketAddr, StatusCode>> + Send + 'static,
    {
        Self {
            authorize: Arc::new(authorize),
            resolve: Arc::new(move |node_id| Box::pin(resolve(node_id))),
        }
    }
}

#[derive(Clone)]
struct PeerTunnelState {
    authorize: Arc<Authorize>,
    resolve: Arc<Resolve>,
    cancel: CancellationToken,
    connections: Arc<Semaphore>,
}

/// An upgraded socket outlives the HTTP connection that admitted it.
/// Keep the bounded pool visible to the owner of this ingress generation.
#[derive(Clone)]
pub(crate) struct Tunnels(Arc<Semaphore>);

impl Tunnels {
    pub(crate) async fn withdraw(&self, window: Duration) {
        // Queue one request for the whole pool. Fairness reserves returned
        // slots, so no new upgrade can overtake withdrawal. Close the pool
        // even on timeout, before releasing the reservation. A timeout is
        // normal for idle persistent links, not proof of a lost response.
        let held = tokio::time::timeout(window, self.0.acquire_many(MAX_CONNECTIONS)).await;
        self.0.close();
        drop(held);
    }
}

/// Make the standalone router used by [`crate::EmbeddedIngress`].
pub(crate) fn router(options: PeerTunnelOptions, cancel: CancellationToken) -> (Router, Tunnels) {
    let state = Arc::new(PeerTunnelState {
        authorize: options.authorize,
        resolve: options.resolve,
        cancel,
        connections: Arc::new(Semaphore::new(MAX_CONNECTIONS as usize)),
    });
    let tunnels = Tunnels(Arc::clone(&state.connections));
    let router = Router::new()
        .route(PEER_TUNNEL_PATH, get(handle_tunnel))
        .with_state(state);
    (router, tunnels)
}

async fn handle_tunnel(
    State(state): State<Arc<PeerTunnelState>>,
    request: Request<Body>,
) -> Response {
    let (mut parts, _) = request.into_parts();

    if let Err(status) = (state.authorize)(&parts) {
        return refusal(status);
    }
    if parts.method != Method::GET
        || parts.uri.path() != PEER_TUNNEL_PATH
        || parts.uri.query().is_some()
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let target = match target_node_id(&parts.headers) {
        Ok(target) => target,
        Err(status) => return status.into_response(),
    };
    if !requested_protocol_is_exact(&parts.headers) {
        return StatusCode::UPGRADE_REQUIRED.into_response();
    }
    let websocket = match WebSocketUpgrade::from_request_parts(&mut parts, &()).await {
        Ok(websocket) => websocket,
        Err(rejection) => return rejection.into_response(),
    };
    if state.cancel.is_cancelled() {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }
    let permit = match state.connections.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return StatusCode::TOO_MANY_REQUESTS.into_response(),
    };

    let deadline = Instant::now() + SETUP_TIMEOUT;
    let address = tokio::select! {
        biased;
        () = state.cancel.cancelled() => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        result = timeout_at(deadline, (state.resolve)(target)) => match result {
            Ok(Ok(address)) => address,
            Ok(Err(status)) => return refusal(status),
            Err(_) => return StatusCode::GATEWAY_TIMEOUT.into_response(),
        },
    };
    let peer = tokio::select! {
        biased;
        () = state.cancel.cancelled() => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
        result = timeout_at(deadline, TcpStream::connect(address)) => match result {
            Ok(Ok(peer)) => peer,
            Ok(Err(_)) => return StatusCode::BAD_GATEWAY.into_response(),
            Err(_) => return StatusCode::GATEWAY_TIMEOUT.into_response(),
        },
    };
    if peer.set_nodelay(true).is_err() {
        return StatusCode::BAD_GATEWAY.into_response();
    }

    let cancel = state.cancel.clone();
    websocket
        .protocols([PEER_TUNNEL_PROTOCOL])
        .max_message_size(MAX_MESSAGE_BYTES)
        .max_frame_size(MAX_MESSAGE_BYTES)
        .on_upgrade(move |socket| async move {
            let _permit: OwnedSemaphorePermit = permit;
            bridge(socket, peer, cancel).await;
        })
        .into_response()
}

fn refusal(status: StatusCode) -> Response {
    if status.is_client_error() || status.is_server_error() {
        status.into_response()
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

fn target_node_id(headers: &http::HeaderMap) -> Result<String, StatusCode> {
    let mut values = headers.get_all("x-agentuplink-peer-target").iter();
    let value = values.next().ok_or(StatusCode::BAD_REQUEST)?;
    if values.next().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    let value = value.to_str().map_err(|_| StatusCode::BAD_REQUEST)?;
    if value.is_empty()
        || value.len() > MAX_TARGET_ID_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(value.to_owned())
}

fn requested_protocol_is_exact(headers: &http::HeaderMap) -> bool {
    let mut values = headers.get_all(header::SEC_WEBSOCKET_PROTOCOL).iter();
    values.next().is_some_and(|value| {
        values.next().is_none() && value.as_bytes() == PEER_TUNNEL_PROTOCOL.as_bytes()
    })
}

async fn bridge(websocket: ws::WebSocket, peer: TcpStream, cancel: CancellationToken) {
    let (mut send, mut recv) = websocket.split();
    let (mut reader, mut writer) = peer.into_split();
    // One bounded buffer per direction. A blocked write must not stop the
    // opposite direction or keep an upgraded connection alive on shutdown.
    let to_owner = async {
        while let Some(Ok(frame)) = recv.next().await {
            match frame {
                ws::Message::Binary(bytes) => {
                    if writer.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                ws::Message::Ping(_) | ws::Message::Pong(_) => {}
                ws::Message::Close(_) | ws::Message::Text(_) => break,
            }
        }
    };
    let from_owner = async {
        let mut buffer = vec![0_u8; MAX_MESSAGE_BYTES];
        loop {
            let len = match reader.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(len) => len,
            };
            let bytes = bytes::Bytes::copy_from_slice(&buffer[..len]);
            if send.send(ws::Message::Binary(bytes)).await.is_err() {
                break;
            }
        }
    };
    // The application protocol uses full-duplex connections. EOF in either
    // direction ends the entire tunnel, with no replay or reconnect here.
    tokio::select! {
        biased;
        () = cancel.cancelled() => {}
        () = to_owner => {}
        () = from_owner => {}
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use axum::{body::Body, http::Request};
    use futures_util::{SinkExt, StreamExt};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        time::timeout,
    };
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{Message, client::IntoClientRequest},
    };
    use tower::ServiceExt as _;

    use super::*;

    #[test]
    fn target_and_protocol_headers_are_single_and_strict() {
        let mut headers = http::HeaderMap::new();
        assert_eq!(target_node_id(&headers), Err(StatusCode::BAD_REQUEST));
        headers.append(
            "x-agentuplink-peer-target",
            http::HeaderValue::from_static("node-1"),
        );
        assert_eq!(target_node_id(&headers).as_deref(), Ok("node-1"));
        headers.append(
            "x-agentuplink-peer-target",
            http::HeaderValue::from_static("node-2"),
        );
        assert_eq!(target_node_id(&headers), Err(StatusCode::BAD_REQUEST));

        let mut headers = http::HeaderMap::new();
        headers.insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static(PEER_TUNNEL_PROTOCOL),
        );
        assert!(requested_protocol_is_exact(&headers));
        headers.append(
            header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static(PEER_TUNNEL_PROTOCOL),
        );
        assert!(!requested_protocol_is_exact(&headers));
    }

    #[test]
    fn target_ids_reject_unsafe_or_unbounded_values() {
        for value in ["node other", "../node", "node,other", "", &"n".repeat(129)] {
            let mut headers = http::HeaderMap::new();
            headers.insert(
                "x-agentuplink-peer-target",
                http::HeaderValue::from_str(value).expect("test header value"),
            );
            assert_eq!(target_node_id(&headers), Err(StatusCode::BAD_REQUEST));
        }
    }

    #[tokio::test]
    async fn authorization_runs_before_resolution_or_websocket_upgrade() {
        let resolutions = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&resolutions);
        let (router, _) = router(
            PeerTunnelOptions::new(
                |_| Err(StatusCode::UNAUTHORIZED),
                move |_| {
                    observed.fetch_add(1, Ordering::SeqCst);
                    async { Ok("127.0.0.1:1".parse().expect("address")) }
                },
            ),
            CancellationToken::new(),
        );
        let response = router
            .oneshot(
                Request::builder()
                    .uri(PEER_TUNNEL_PATH)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .expect("router response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(resolutions.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn websocket_binary_payload_is_bridged_opaquely_to_the_private_socket() {
        const TARGET: &str = "node-a";
        const REQUEST: &[u8] = b"opaque inner TLS bytes";
        const RESPONSE: &[u8] = b"opaque peer response";

        let peer_listener = TcpListener::bind("127.0.0.1:0").await.expect("peer bind");
        let peer_address = peer_listener.local_addr().expect("peer address");
        let peer = tokio::spawn(async move {
            let (mut stream, _) = peer_listener.accept().await.expect("peer accept");
            let mut request = vec![0; REQUEST.len()];
            stream
                .read_exact(&mut request)
                .await
                .expect("read opaque bytes");
            assert_eq!(request, REQUEST);
            stream
                .write_all(RESPONSE)
                .await
                .expect("write opaque bytes");
            // Leave both sockets idle and open. Cancelling the generation
            // must close the TCP side even if the remote sends nothing.
            let mut next = [0_u8];
            assert_eq!(stream.read(&mut next).await.expect("shutdown EOF"), 0);
        });

        let route_listener = TcpListener::bind("127.0.0.1:0").await.expect("route bind");
        let route_address = route_listener.local_addr().expect("route address");
        let cancel = CancellationToken::new();
        let (router, tunnels) = router(
            PeerTunnelOptions::new(
                |_| Ok(()),
                move |node_id| async move {
                    (node_id == TARGET)
                        .then_some(peer_address)
                        .ok_or(StatusCode::NOT_FOUND)
                },
            ),
            cancel.clone(),
        );
        let server_cancel = cancel.clone();
        let server = tokio::spawn(async move {
            tokio::select! {
                biased;
                () = server_cancel.cancelled() => {}
                result = axum::serve(route_listener, router) => {
                    result.expect("serve peer tunnel route");
                }
            }
        });

        let mut request = format!("ws://{route_address}{PEER_TUNNEL_PATH}")
            .into_client_request()
            .expect("WebSocket request");
        request.headers_mut().insert(
            "x-agentuplink-peer-target",
            http::HeaderValue::from_static(TARGET),
        );
        request.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static(PEER_TUNNEL_PROTOCOL),
        );
        let (mut websocket, response) = connect_async(request).await.expect("tunnel upgrade");
        assert_eq!(response.status(), StatusCode::SWITCHING_PROTOCOLS);
        // The HTTP upgrade has returned and the landing relay has no
        // local exit. Its durable lease must still protect opaque traffic
        // until the owner behind the private socket finishes.
        let withdraw = tunnels.withdraw(Duration::from_secs(5));
        tokio::pin!(withdraw);
        assert!(futures_util::poll!(&mut withdraw).is_pending());
        assert!(tunnels.0.try_acquire().is_err());
        websocket
            .send(Message::Binary(bytes::Bytes::from_static(REQUEST)))
            .await
            .expect("send opaque bytes");
        let received = timeout(Duration::from_secs(2), async {
            let mut bytes = Vec::new();
            while bytes.len() < RESPONSE.len() {
                let Some(Ok(Message::Binary(chunk))) = websocket.next().await else {
                    panic!("expected binary response");
                };
                bytes.extend_from_slice(&chunk);
            }
            bytes
        })
        .await
        .expect("peer response deadline");
        assert_eq!(received, RESPONSE);
        cancel.cancel();
        timeout(Duration::from_secs(2), peer)
            .await
            .expect("idle tunnel ignored cancellation")
            .expect("peer task");
        timeout(Duration::from_secs(1), &mut withdraw)
            .await
            .expect("released tunnel");
        assert!(tunnels.0.is_closed());
        server.await.expect("route server task");
    }

    #[tokio::test(start_paused = true)]
    async fn idle_tunnels_never_extend_the_lease_beyond_the_leave_window() {
        let pool = Tunnels(Arc::new(Semaphore::new(MAX_CONNECTIONS as usize)));
        let _live = pool.0.try_acquire().expect("lease");
        let leave = Duration::from_secs(7);
        let start = Instant::now();
        pool.withdraw(leave).await;
        assert_eq!(start.elapsed(), leave);
        assert!(pool.0.is_closed());
        let empty = Tunnels(Arc::new(Semaphore::new(MAX_CONNECTIONS as usize)));
        empty.withdraw(leave).await;
        assert_eq!(start.elapsed(), leave);
        assert!(empty.0.is_closed());
    }
}
