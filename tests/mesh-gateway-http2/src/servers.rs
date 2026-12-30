//! Independent authenticated servers. All listeners and traffic stay on loopback.
use crate::{DIAL_TIMEOUT, FixtureError, FixtureResult, adapter::limits};
use bytes::Bytes;
use h2::Reason;
use http::{Method, Request, Response, StatusCode};
use mesh_transport::http2::{self, ServerTls};
use rustls::{
    ClientConfig, ServerConfig,
    pki_types::{CertificateDer, ServerName},
};
use std::{
    future::poll_fn,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Notify,
    task::{JoinHandle, JoinSet},
    time::{Instant, timeout_at},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

#[derive(Default)]
pub(super) struct PeerMetrics {
    pub(super) connections: AtomicUsize,
    pub(super) echo: AtomicUsize,
    pub(super) health: AtomicUsize,
    pub(super) bulk_admitted: AtomicUsize,
    pub(super) bulk_cancelled: AtomicUsize,
    pub(super) refused: AtomicUsize,
    pub(super) bulk_started: Notify,
    pub(super) effect_ready: Notify,
    pub(super) dispatch_seen: Notify,
    pub(super) attempts: AtomicUsize,
    pub(super) dispatched: AtomicUsize,
}

pub(super) fn spawn_direct_server(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    expected_client: CertificateDer<'static>,
    metrics: Arc<PeerMetrics>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Ok((socket, _)) = listener.accept().await else {
            return;
        };
        let Ok(tls) = TlsAcceptor::from(config).accept(socket).await else {
            return;
        };
        let peer_leaf = tls
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|certificates| certificates.first());
        if peer_leaf != Some(&expected_client) {
            return;
        }
        metrics.connections.fetch_add(1, Ordering::AcqRel);
        let Ok(mut connection) = h2::server::Builder::new().handshake::<_, Bytes>(tls).await else {
            return;
        };
        let mut handlers = JoinSet::new();
        loop {
            tokio::select! {
                result = connection.accept() => {
                    let Some(Ok((request, mut respond))) = result else { break; };
                    if request.method() != Method::POST || request.uri().path() != "/echo" {
                        respond.send_reset(Reason::REFUSED_STREAM);
                        metrics.refused.fetch_add(1, Ordering::AcqRel);
                        continue;
                    }
                    let metrics = Arc::clone(&metrics);
                    handlers.spawn(async move {
                        let mut body = request.into_body();
                        let mut received = Vec::new();
                        while let Some(chunk) = body.data().await {
                            let Ok(chunk) = chunk else { return; };
                            let length = chunk.len();
                            if body.flow_control().release_capacity(length).is_err() {
                                return;
                            }
                            received.extend_from_slice(&chunk);
                        }
                        if received != b"synthetic request" {
                            return;
                        }
                        metrics.echo.fetch_add(1, Ordering::AcqRel);
                        let response = Response::builder().status(StatusCode::OK).body(());
                        let Ok(response) = response else { return; };
                        let Ok(mut send) = respond.send_response(response, false) else { return; };
                        let _ = send.send_data(Bytes::from_static(b"synthetic response"), true);
                    });
                }
                joined = handlers.join_next(), if !handlers.is_empty() => {
                    let _ = joined;
                }
            }
        }
    })
}

pub(super) fn tls_server_config(mut config: Arc<ServerConfig>, alpn: bool) -> Arc<ServerConfig> {
    if alpn {
        Arc::make_mut(&mut config).alpn_protocols = vec![b"h2".to_vec()];
    }
    config
}

#[derive(Clone, Copy)]
enum GatewayRoute {
    Echo,
    Health,
    Bulk,
    Effect,
}

#[derive(Clone, Copy)]
pub(super) enum PeerRole {
    Gateway,
    LoseEffectReply,
}

pub(super) fn spawn_gateway_server(
    listener: TcpListener,
    config: Arc<ServerConfig>,
    expected_client: CertificateDer<'static>,
    metrics: Arc<PeerMetrics>,
    role: PeerRole,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                _ = connections.join_next(), if !connections.is_empty() => {}
                socket = listener.accept() => {
                    let Ok((socket,_)) = socket else { break };
                    connections.spawn(serve_gateway_connection(
                        socket, Arc::clone(&config), expected_client.clone(), Arc::clone(&metrics), role,
                    ));
                }
            }
        }
    })
}

async fn serve_gateway_connection(
    socket: TcpStream,
    config: Arc<ServerConfig>,
    expected_client: CertificateDer<'static>,
    metrics: Arc<PeerMetrics>,
    role: PeerRole,
) -> FixtureResult<()> {
    let deadline = Instant::now() + DIAL_TIMEOUT;
    let (identity, tls) = ServerTls::new(config).accept(socket, deadline).await?;
    if identity.leaf() != &expected_client {
        return Err(FixtureError::Code("client_identity_rejected"));
    }
    metrics.connections.fetch_add(1, Ordering::AcqRel);
    let mut connection = http2::server_handshake(tls, identity, limits(), deadline).await?;
    let mut handlers = JoinSet::new();
    loop {
        tokio::select! {
            joined = handlers.join_next(), if !handlers.is_empty() => {
                // A counted mutation deliberately loses its reply and the
                // entire connection. Ordinary handlers leave it available.
                match joined {
                    Some(Ok(Ok(GatewayRoute::Effect))) => return Ok(()),
                    Some(Ok(Err(error))) => return Err(error),
                    Some(Err(_)) => return Err(FixtureError::Code("handler_failed")),
                    _ => {}
                }
            }
            pending = connection.accept() => {
                let Some(pending) = pending? else { break; };
                if pending.peer_identity().leaf() != &expected_client {
                    pending.refuse();
                    metrics.refused.fetch_add(1, Ordering::AcqRel);
                    continue;
                }
                let request = pending.request();
                let route = match (role, request.method(), request.uri().path()) {
                    (_, &Method::GET, "/health") => Some(GatewayRoute::Health),
                    (PeerRole::Gateway, &Method::POST, "/echo") => Some(GatewayRoute::Echo),
                    (PeerRole::Gateway, &Method::POST, "/bulk") => Some(GatewayRoute::Bulk),
                    (PeerRole::LoseEffectReply, &Method::POST, "/effect") => Some(GatewayRoute::Effect),
                    _ => None,
                };
                let Some(route) = route else {
                    pending.refuse();
                    metrics.refused.fetch_add(1, Ordering::AcqRel);
                    continue;
                };
                let (_, stream) = pending.admit();
                // Reading a body inline would stop polling the H2 driver.
                // Headers and DATA need not arrive in the same socket read.
                handlers.spawn(serve_gateway_stream(stream, route, Arc::clone(&metrics)));
            }
        }
    }
    Ok(())
}

async fn serve_gateway_stream(
    stream: http2::Http2ServerStream,
    route: GatewayRoute,
    metrics: Arc<PeerMetrics>,
) -> FixtureResult<GatewayRoute> {
    let (mut send, mut recv) = stream.split();
    let deadline = Instant::now() + DIAL_TIMEOUT;
    match route {
        GatewayRoute::Echo => {
            let body = read_server_body(&mut recv, deadline).await?;
            if body != b"synthetic request" {
                return Err(FixtureError::Code("echo_request_mismatch"));
            }
            metrics.echo.fetch_add(1, Ordering::AcqRel);
            send_gateway_response(&mut send, b"synthetic response").await?;
        }
        GatewayRoute::Health => {
            if !read_server_body(&mut recv, deadline).await?.is_empty() {
                return Err(FixtureError::Code("health_request_body"));
            }
            metrics.health.fetch_add(1, Ordering::AcqRel);
            send_gateway_response(&mut send, b"ok").await?;
        }
        GatewayRoute::Effect => {
            metrics.attempts.fetch_add(1, Ordering::AcqRel);
            metrics.effect_ready.notify_one();
            if read_server_body(&mut recv, deadline).await? != b"synthetic write" {
                return Err(FixtureError::Code("effect_request_mismatch"));
            }
            metrics.dispatched.fetch_add(1, Ordering::AcqRel);
            metrics.dispatch_seen.notify_one();
        }
        GatewayRoute::Bulk => {
            metrics.bulk_admitted.fetch_add(1, Ordering::AcqRel);
            metrics.bulk_started.notify_one();
            send.send_response(
                Response::builder()
                    .status(StatusCode::OK)
                    .body(())
                    .map_err(|_| FixtureError::Code("bulk_response_build"))?,
            )
            .await?;
            let reset = timeout_at(
                Instant::now() + Duration::from_secs(5),
                poll_fn(|context| send.poll_reset(context)),
            )
            .await;
            if matches!(reset, Ok(http2::Error::Cancelled)) {
                metrics.bulk_cancelled.fetch_add(1, Ordering::AcqRel);
            }
        }
    }
    Ok(route)
}

async fn read_server_body(
    recv: &mut http2::ServerRecv,
    deadline: Instant,
) -> FixtureResult<Vec<u8>> {
    let mut body = Vec::new();
    while let Some(chunk) = recv.recv_chunk_until(deadline).await? {
        if body.len().saturating_add(chunk.len()) > 64 * 1024 {
            return Err(FixtureError::Code("request_body_bound"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

async fn send_gateway_response(
    send: &mut http2::ServerSend,
    body: &'static [u8],
) -> FixtureResult<()> {
    let response = Response::builder()
        .status(StatusCode::OK)
        .body(())
        .map_err(|_| FixtureError::Code("response_build"))?;
    send.send_response(response).await?;
    if !body.is_empty() {
        send.send_chunk(Bytes::from_static(body)).await?;
    }
    send.finish().await?;
    Ok(())
}

pub(super) async fn direct_h2_echo(
    address: SocketAddr,
    server_name: &'static str,
    tls_config: Arc<ClientConfig>,
) -> FixtureResult<Vec<u8>> {
    let deadline = Instant::now() + DIAL_TIMEOUT;
    let socket = timeout_at(deadline, TcpStream::connect(address))
        .await
        .map_err(|_| FixtureError::Code("direct_connect_timeout"))??;
    let mut config = (*tls_config).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    config.enable_early_data = false;
    let name = ServerName::try_from(server_name.to_owned())
        .map_err(|_| FixtureError::Code("direct_server_name"))?;
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, socket)
        .await
        .map_err(|_| FixtureError::Code("direct_tls"))?;
    let (sender, connection) = h2::client::Builder::new()
        .enable_push(false)
        .handshake::<_, Bytes>(tls)
        .await
        .map_err(|_| FixtureError::DirectH2)?;
    let driver = tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{server_name}/echo"))
        .body(())
        .map_err(|_| FixtureError::Code("direct_request_build"))?;
    let (response, mut send) = sender
        .ready()
        .await
        .map_err(|_| FixtureError::DirectH2)?
        .send_request(request, false)
        .map_err(|_| FixtureError::DirectH2)?;
    send.send_data(Bytes::from_static(b"synthetic request"), true)
        .map_err(|_| FixtureError::DirectH2)?;
    let response = timeout_at(deadline, response)
        .await
        .map_err(|_| FixtureError::Code("direct_response_timeout"))?
        .map_err(|_| FixtureError::DirectH2)?;
    ensure!(response.status() == StatusCode::OK, "direct_status");
    let mut receive = response.into_body();
    let mut body = Vec::new();
    while let Some(chunk) = timeout_at(deadline, receive.data())
        .await
        .map_err(|_| FixtureError::Code("direct_body_timeout"))?
    {
        let chunk = chunk.map_err(|_| FixtureError::DirectH2)?;
        receive
            .flow_control()
            .release_capacity(chunk.len())
            .map_err(|_| FixtureError::DirectH2)?;
        body.extend_from_slice(&chunk);
    }
    driver.abort();
    let _ = driver.await;
    Ok(body)
}

pub(super) async fn bind_loopback() -> FixtureResult<(TcpListener, SocketAddr)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address = listener.local_addr()?;
    Ok((listener, address))
}
