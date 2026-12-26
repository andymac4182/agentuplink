//! Exercise real TLS sockets. Each request waits for an explicit test
//! response, so concurrency, cancellation and admission need no sleeps.

use std::{io::ErrorKind, sync::Arc, time::Duration};

use bytes::Bytes;
use http::{Request, Response, Version};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rcgen::{CertificateParams, KeyPair, SanType};
use rustls::{NamedGroup, ServerConfig, pki_types::PrivatePkcs8KeyDer};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_util::{sync::CancellationToken, task::AbortOnDropHandle};
use tunnel_caller::{
    CallRequest, CallResponse, Caller, CallerConfig, CallerError, HTTP2_MAX_IN_FLIGHT,
    HTTP2_MAX_IN_FLIGHT_CEILING, Http2CallError, Http2Caller, Origin, Target, Trust,
};
use uuid::Uuid;

const GUARD: Duration = Duration::from_secs(10);
const SERVICE: Uuid = Uuid::from_u128(7);
const TARGET: Target = Target::ExitNode(Uuid::from_u128(3));
type ResultOfCall = Result<CallResponse, Http2CallError>;

struct Pending {
    connection: usize,
    disconnect: CancellationToken,
    request: Request<Bytes>,
    reply: oneshot::Sender<Bytes>,
}

impl Pending {
    fn respond(self, body: impl Into<Bytes>) {
        self.reply.send(body.into()).expect("live stream");
    }
}

struct Relay {
    caller: Caller,
    requests: mpsc::Receiver<Pending>,
    connection: AbortOnDropHandle<()>,
    listener: Arc<TcpListener>,
}

enum Session {
    Http2,
    NoAlpn,
    CloseBeforeTls,
    StallTls(oneshot::Sender<()>),
}

impl Relay {
    async fn start(config: CallerConfig, advertise_h2: bool) -> Self {
        let session = if advertise_h2 {
            Session::Http2
        } else {
            Session::NoAlpn
        };
        Self::start_specs(config, vec![session]).await
    }

    async fn start_specs(config: CallerConfig, specs: Vec<Session>) -> Self {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65).unwrap();
        let mut params = CertificateParams::default();
        params
            .subject_alt_names
            .push(SanType::IpAddress([127, 0, 0, 1].into()));
        let cert = params.self_signed(&key).unwrap();
        let tls = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )
        .unwrap();
        let mut h2_tls = tls.clone();
        h2_tls.alpn_protocols.push(b"h2".to_vec());
        let h2_acceptor = TlsAcceptor::from(Arc::new(h2_tls));
        let no_alpn_acceptor = TlsAcceptor::from(Arc::new(tls));
        let listener = Arc::new(TcpListener::bind(("127.0.0.1", 0)).await.unwrap());
        let origin = Origin::https(&format!("https://{}", listener.local_addr().unwrap())).unwrap();
        let caller = Caller::new(
            origin,
            CallerConfig {
                trust: Trust::CustomPem(cert.pem().into_bytes()),
                require_hybrid: true,
                ..config
            },
        )
        .unwrap();
        let (tx, requests) = mpsc::channel(HTTP2_MAX_IN_FLIGHT_CEILING);
        let incoming = Arc::clone(&listener);
        let connection = AbortOnDropHandle::new(tokio::spawn(async move {
            let mut sessions = JoinSet::new();
            for (connection, spec) in specs.into_iter().enumerate() {
                let (tcp, _) = incoming.accept().await.unwrap();
                let advertise_h2 = match spec {
                    Session::Http2 => true,
                    Session::NoAlpn => false,
                    Session::CloseBeforeTls => continue,
                    Session::StallTls(ready) => {
                        // Earlier TLS handshakes have finished. Hold this one
                        // until the client cancels it, draining its ClientHello.
                        ready.send(()).unwrap();
                        let mut buf = [0; 4096];
                        loop {
                            tcp.readable().await.unwrap();
                            match tcp.try_read(&mut buf) {
                                Ok(0) => break,
                                Ok(_) => {}
                                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                                Err(e) if e.kind() == ErrorKind::ConnectionReset => break,
                                Err(e) => panic!("stalled socket: {e}"),
                            }
                        }
                        continue;
                    }
                };
                let acceptor = if advertise_h2 {
                    &h2_acceptor
                } else {
                    &no_alpn_acceptor
                };
                let stream = acceptor.accept(tcp).await.unwrap();
                let tls = &stream.get_ref().1;
                assert_eq!(
                    tls.negotiated_key_exchange_group().unwrap().name(),
                    NamedGroup::X25519MLKEM768
                );
                assert_eq!(
                    tls.alpn_protocol(),
                    advertise_h2.then_some(b"h2".as_slice())
                );
                if !advertise_h2 {
                    continue;
                }
                let tx = tx.clone();
                sessions.spawn(async move {
                    let close = CancellationToken::new();
                    let disconnect = close.clone();
                    let service = service_fn(move |request: Request<Incoming>| {
                        let tx = tx.clone();
                        let disconnect = disconnect.clone();
                        async move {
                            let (parts, body) = request.into_parts();
                            let request = Request::from_parts(
                                parts,
                                body.collect().await.unwrap().to_bytes(),
                            );
                            let (reply, rx) = oneshot::channel();
                            tx.send(Pending {
                                connection,
                                disconnect,
                                request,
                                reply,
                            })
                            .await
                            .map_err(|_| ErrorKind::BrokenPipe)?;
                            let bytes = rx.await.map_err(|_| ErrorKind::BrokenPipe)?;
                            Ok::<_, std::io::Error>(Response::new(Full::new(bytes)))
                        }
                    });
                    let server = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
                    tokio::select! {
                        _ = close.cancelled() => {}
                        _ = server.serve_connection(TokioIo::new(stream), service) => {}
                    }
                });
            }
            while let Some(done) = sessions.join_next().await {
                done.unwrap();
            }
        }));
        Self {
            caller,
            requests,
            connection,
            listener,
        }
    }

    async fn open(config: CallerConfig) -> (Self, Http2Caller) {
        let relay = Self::start(config, true).await;
        let client = relay.caller.connect_http2().await.unwrap();
        (relay, client)
    }

    async fn open_pool(config: CallerConfig, connections: usize) -> (Self, Http2Caller) {
        let relay =
            Self::start_specs(config, (0..connections).map(|_| Session::Http2).collect()).await;
        let client = relay.caller.connect_http2_pool(connections).await.unwrap();
        (relay, client)
    }

    async fn next(&mut self) -> Pending {
        timeout(GUARD, self.requests.recv())
            .await
            .expect("request deadline")
            .expect("request")
    }

    // All expected handshakes have finished before this check. If the
    // caller reconnected, that socket will be ahead of the test connection
    // in the accept queue. A pending readiness notification alone cannot
    // prove that the queue was empty.
    async fn empty_backlog(&self) -> bool {
        timeout(GUARD, async {
            let probe = TcpStream::connect(self.listener.local_addr().unwrap())
                .await
                .unwrap();
            let (_accepted, peer) = self.listener.accept().await.unwrap();
            peer == probe.local_addr().unwrap()
        })
        .await
        .expect("listener backlog deadline")
    }

    async fn no_other_calls(&mut self) {
        assert!(self.requests.try_recv().is_err());
        assert!(self.empty_backlog().await, "unexpected reconnect");
        assert!(self.requests.try_recv().is_err());
    }

    async fn wait_for_close(&mut self) {
        self.wait_for_server_task().await;
        self.no_other_calls().await;
    }

    async fn wait_for_server_task(&mut self) {
        timeout(GUARD, &mut self.connection)
            .await
            .expect("close deadline")
            .expect("server task");
    }
}

#[tokio::test]
async fn backlog_check_detects_an_unexpected_connection() {
    let mut relay = Relay::start_specs(CallerConfig::default(), vec![]).await;
    relay.wait_for_server_task().await;
    assert!(relay.empty_backlog().await);
    let _unexpected = timeout(
        GUARD,
        TcpStream::connect(relay.listener.local_addr().unwrap()),
    )
    .await
    .expect("connect deadline")
    .unwrap();
    assert!(!relay.empty_backlog().await);
}

fn send(client: &Http2Caller, path: &str) -> JoinHandle<ResultOfCall> {
    let client = client.clone();
    let request = CallRequest::get(path).unwrap();
    tokio::spawn(async move { client.call(TARGET, SERVICE, request).await })
}

fn send_post(client: &Http2Caller, path: &str) -> JoinHandle<ResultOfCall> {
    let client = client.clone();
    let request = CallRequest::post(path).unwrap().with_body("synthetic-post");
    tokio::spawn(async move { client.call(TARGET, SERVICE, request).await })
}

async fn finish(job: JoinHandle<ResultOfCall>) -> ResultOfCall {
    timeout(GUARD, job)
        .await
        .expect("call deadline")
        .expect("caller task")
}

#[tokio::test]
async fn clones_keep_receipts_routes_and_credentials_separate_on_one_tls_session() {
    let (mut relay, client) = Relay::open(CallerConfig::default()).await;
    let mut jobs = Vec::new();
    let cases = [
        (
            Target::ExitNode(Uuid::from_u128(1)),
            "x-exit-node-id",
            "/alpha?detail=one",
            "one",
        ),
        (
            Target::Group(Uuid::from_u128(2)),
            "x-exit-node-group-id",
            "/be%74a?detail=two",
            "two",
        ),
    ];
    for (i, (target, _, path, tag)) in cases.iter().copied().enumerate() {
        let session = client.clone();
        let req = CallRequest::post(path)
            .unwrap()
            .with_bearer_token(tag)
            .unwrap()
            .with_workload_authorization(&format!("Bearer work-{tag}"))
            .unwrap()
            .with_header("accept", "application/octet-stream")
            .unwrap()
            .with_body(tag);
        let service = Uuid::from_u128(10 + i as u128);
        jobs.push(tokio::spawn(async move {
            session.call(target, service, req).await
        }));
    }
    let mut pending = [relay.next().await, relay.next().await];
    pending.sort_by(|a, b| a.request.uri().path().cmp(b.request.uri().path()));
    for (i, stream) in pending.into_iter().enumerate().rev() {
        let (_, selector, path, tag) = cases[i];
        let req = &stream.request;
        assert_eq!(req.version(), Version::HTTP_2);
        assert_eq!(req.uri().scheme_str(), Some("https"));
        assert_eq!(
            req.uri().authority().unwrap().as_str(),
            relay.caller.origin().authority()
        );
        assert_eq!(req.uri().path_and_query().unwrap().as_str(), path);
        let h = req.headers();
        assert_eq!(h[selector], Uuid::from_u128(1 + i as u128).to_string());
        assert_eq!(
            h["x-service-id"],
            Uuid::from_u128(10 + i as u128).to_string()
        );
        assert_eq!(h["authorization"], format!("Bearer {tag}"));
        assert_eq!(h["x-authorization"], format!("Bearer work-{tag}"));
        assert_eq!(h["accept"], "application/octet-stream");
        for absent in ["host", "connection", cases[1 - i].1] {
            assert!(!h.contains_key(absent));
        }
        assert_eq!(req.body().as_ref(), tag.as_bytes());
        stream.respond(tag);
    }
    for (job, (_, _, _, tag)) in jobs.into_iter().zip(cases) {
        assert_eq!(finish(job).await.unwrap().body().as_ref(), tag.as_bytes());
    }
    // Dropping one clone must not close the siblings. Dropping the last
    // must release the transport even if the original H1 caller lives on.
    drop(client);
    relay.wait_for_close().await;
}

#[tokio::test]
async fn one_timeout_and_oversize_body_leave_the_session_usable() {
    let (mut relay, client) = Relay::open(CallerConfig {
        timeout: Duration::from_secs(1),
        response_body_bytes: 4,
        ..CallerConfig::default()
    })
    .await;
    let stalled = send(&client, "/held");
    let held = relay.next().await;
    let large = send(&client, "/large");
    relay.next().await.respond("12345");
    assert_eq!(
        finish(large).await.unwrap_err(),
        Http2CallError::Call(CallerError::ResponseTooLarge)
    );
    let ok = send(&client, "/ok");
    relay.next().await.respond("ok");
    assert_eq!(finish(ok).await.unwrap().body().as_ref(), b"ok");
    assert_eq!(
        finish(stalled).await.unwrap_err(),
        Http2CallError::Call(CallerError::Timeout)
    );
    drop(held);
    let later = send(&client, "/later");
    relay.next().await.respond("next");
    assert_eq!(finish(later).await.unwrap().body().as_ref(), b"next");
    relay.no_other_calls().await;
}

#[tokio::test]
async fn disconnect_after_dispatch_does_not_retry_an_ambiguous_post() {
    let (mut relay, client) = Relay::open(CallerConfig::default()).await;
    let copy = client.clone();
    let job = tokio::spawn(async move {
        copy.call(
            TARGET,
            SERVICE,
            CallRequest::post("/action").unwrap().with_body("one"),
        )
        .await
    });
    let held = relay.next().await;
    relay.connection.abort();
    let _ = (&mut relay.connection).await;
    drop(held);
    for call in [job, send(&client, "/new")] {
        assert_eq!(
            finish(call).await.unwrap_err(),
            Http2CallError::Call(CallerError::Transport)
        );
    }
    relay.no_other_calls().await;
}

#[tokio::test]
async fn no_http_or_downgrade_without_negotiated_h2() {
    let mut relay = Relay::start(CallerConfig::default(), false).await;
    assert_eq!(
        relay.caller.connect_http2().await.unwrap_err(),
        CallerError::Transport
    );
    relay.wait_for_close().await;
}

#[tokio::test]
async fn admission_is_bounded_across_clones_and_releases_slots() {
    assert_eq!(HTTP2_MAX_IN_FLIGHT, 16);
    let (mut relay, client) = Relay::open(CallerConfig::default()).await;
    let jobs: Vec<_> = (0..HTTP2_MAX_IN_FLIGHT)
        .map(|_| send(&client, "/hold"))
        .collect();
    let mut held = Vec::new();
    for _ in 0..HTTP2_MAX_IN_FLIGHT {
        held.push(relay.next().await);
    }
    assert_eq!(
        finish(send(&client, "/busy")).await.unwrap_err(),
        Http2CallError::Busy
    );
    relay.no_other_calls().await;
    for request in held {
        request.respond("ok");
    }
    for job in jobs {
        finish(job).await.unwrap();
    }
    let last = send(&client, "/last");
    relay.next().await.respond("ok");
    finish(last).await.unwrap();
    relay.no_other_calls().await;
}

#[tokio::test]
async fn a_raised_limit_admits_that_many_calls_and_no_more() {
    const CALLS: usize = 150;
    let config = CallerConfig {
        http2_max_in_flight: CALLS,
        ..CallerConfig::default()
    };
    // The test relay allows 200 streams on one connection.
    let (mut relay, client) = Relay::open(config).await;
    let jobs: Vec<_> = (0..CALLS).map(|_| send(&client, "/hold")).collect();
    let mut held = Vec::new();
    for _ in 0..CALLS {
        held.push(relay.next().await);
    }
    assert_eq!(
        finish(send(&client, "/busy")).await.unwrap_err(),
        Http2CallError::Busy
    );
    for request in held {
        request.respond("ok");
    }
    for job in jobs {
        assert_eq!(finish(job).await.unwrap().body().as_ref(), b"ok");
    }
    relay.no_other_calls().await;
}

#[test]
fn the_in_flight_limit_is_checked_before_any_connection() {
    let origin = || Origin::https("https://relay.example").unwrap();
    let caller = |http2_max_in_flight| {
        Caller::new(
            origin(),
            CallerConfig {
                http2_max_in_flight,
                ..CallerConfig::default()
            },
        )
    };
    for limit in [1, HTTP2_MAX_IN_FLIGHT, HTTP2_MAX_IN_FLIGHT_CEILING] {
        assert!(caller(limit).is_ok(), "{limit}");
    }
    for limit in [0, HTTP2_MAX_IN_FLIGHT_CEILING + 1] {
        let error = caller(limit).expect_err("out of range");
        assert_eq!(error, CallerError::InvalidInFlight);
        assert_eq!(error.to_string(), "http2_max_in_flight must be 1..=1024");
    }
}

#[tokio::test]
async fn invalid_ids_and_oversized_requests_fail_before_dispatch() {
    let (mut relay, client) = Relay::open(CallerConfig {
        request_body_bytes: 3,
        ..CallerConfig::default()
    })
    .await;
    for (target, id) in [
        (Target::ExitNode(Uuid::nil()), SERVICE),
        (Target::Group(Uuid::nil()), SERVICE),
        (TARGET, Uuid::nil()),
    ] {
        let err = client
            .call(target, id, CallRequest::get("/invalid").unwrap())
            .await
            .unwrap_err();
        assert_eq!(err, Http2CallError::Call(CallerError::InvalidRequest));
    }
    let large = CallRequest::post("/large").unwrap().with_body("four");
    assert_eq!(
        client.call(TARGET, SERVICE, large).await.unwrap_err(),
        Http2CallError::Call(CallerError::RequestTooLarge)
    );
    relay.no_other_calls().await;
}

// Poll and cancel calls without yielding to the connection driver. Until
// Hyper discards each queued request it must still consume a shared slot.
#[tokio::test(flavor = "current_thread")]
async fn cancelling_before_dispatch_cannot_fill_an_unbounded_queue() {
    use std::task::{Context, Poll, Waker};

    let (mut relay, client) = Relay::open(CallerConfig::default()).await;
    let poll_once = || {
        let request = CallRequest::post("/cancel").unwrap().with_body("unused");
        let mut call = std::pin::pin!(client.call(TARGET, SERVICE, request));
        call.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    };
    for _ in 0..HTTP2_MAX_IN_FLIGHT {
        assert!(poll_once().is_pending());
    }
    assert!(matches!(
        poll_once(),
        Poll::Ready(Err(Http2CallError::Busy))
    ));
    let after = async {
        loop {
            let request = CallRequest::get("/after").unwrap();
            match client.call(TARGET, SERVICE, request).await {
                Err(Http2CallError::Busy) => tokio::task::yield_now().await,
                result => break result.unwrap(),
            }
        }
    };
    timeout(GUARD, async {
        tokio::join!(after, async {
            let pending = relay.next().await;
            assert_eq!(pending.request.uri().path(), "/after");
            pending.respond("ok");
        });
    })
    .await
    .expect("free queued slots");
    relay.no_other_calls().await;
}

async fn wait_for_active_connections(client: &Http2Caller, expected: usize) {
    timeout(GUARD, async {
        loop {
            if client.active_connections() == expected {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("active connection count");
}

#[tokio::test]
async fn pool_balances_concurrent_calls_across_three_tls_sessions() {
    let (mut relay, client) = Relay::open_pool(CallerConfig::default(), 3).await;
    assert_eq!(client.active_connections(), 3);

    let jobs: Vec<_> = (0..12)
        .map(|slot| send(&client, &format!("/pool?slot={slot}")))
        .collect();
    let mut counts = [0_usize; 3];
    for _ in 0..jobs.len() {
        let pending = relay.next().await;
        counts[pending.connection] += 1;
        pending.respond("ok");
    }
    assert_eq!(counts, [4, 4, 4]);
    for job in jobs {
        assert_eq!(finish(job).await.unwrap().body().as_ref(), b"ok");
    }
    relay.no_other_calls().await;
    drop(client);
    relay.wait_for_close().await;
}

#[tokio::test]
async fn pool_admission_is_shared_across_clones_and_connections() {
    assert_eq!(HTTP2_MAX_IN_FLIGHT, 16);
    let (mut relay, client) = Relay::open_pool(CallerConfig::default(), 4).await;
    assert_eq!(client.active_connections(), 4);
    let jobs: Vec<_> = (0..HTTP2_MAX_IN_FLIGHT)
        .map(|slot| send(&client, &format!("/pool-hold?slot={slot}")))
        .collect();
    let mut held = Vec::new();
    for _ in 0..HTTP2_MAX_IN_FLIGHT {
        held.push(relay.next().await);
    }
    assert_eq!(
        finish(send(&client, "/pool-busy")).await.unwrap_err(),
        Http2CallError::Busy
    );
    relay.no_other_calls().await;
    for pending in held {
        pending.respond("ok");
    }
    for job in jobs {
        finish(job).await.unwrap();
    }
    drop(client);
    relay.wait_for_close().await;
}

#[tokio::test]
async fn known_closed_pool_connection_is_skipped_and_post_is_not_resent() {
    let (mut relay, client) = Relay::open_pool(CallerConfig::default(), 3).await;
    let interrupted = send_post(&client, "/close-post");
    let pending = relay.next().await;
    let closed_connection = pending.connection;
    assert_eq!(pending.request.body().as_ref(), b"synthetic-post");
    pending.disconnect.cancel();
    assert_eq!(
        finish(interrupted).await.unwrap_err(),
        Http2CallError::Call(CallerError::Transport)
    );
    wait_for_active_connections(&client, 2).await;
    assert_eq!(client.active_connections(), 2);
    assert!(relay.requests.try_recv().is_err());

    let mut counts = [0_usize; 3];
    let jobs: Vec<_> = (0..4)
        .map(|slot| send(&client, &format!("/sibling?slot={slot}")))
        .collect();
    for _ in 0..jobs.len() {
        let pending = relay.next().await;
        assert_ne!(pending.connection, closed_connection);
        counts[pending.connection] += 1;
        pending.respond("sibling");
    }
    counts.sort_unstable();
    assert_eq!(counts, [0, 2, 2]);
    for job in jobs {
        assert_eq!(finish(job).await.unwrap().body().as_ref(), b"sibling");
    }
    relay.no_other_calls().await;
    drop(client);
    relay.wait_for_close().await;
}

#[tokio::test]
async fn pool_size_bounds_refuse_without_opening_a_socket() {
    let relay = Relay::start(CallerConfig::default(), true).await;
    for count in [0, HTTP2_MAX_IN_FLIGHT + 1] {
        assert_eq!(
            relay.caller.connect_http2_pool(count).await.unwrap_err(),
            CallerError::InvalidRequest
        );
    }
}

#[tokio::test]
async fn pool_setup_failure_releases_the_first_tls_connection() {
    for failure in [Session::CloseBeforeTls, Session::NoAlpn] {
        let mut relay =
            Relay::start_specs(CallerConfig::default(), vec![Session::Http2, failure]).await;
        assert_eq!(
            timeout(GUARD, relay.caller.connect_http2_pool(2))
                .await
                .unwrap()
                .unwrap_err(),
            CallerError::Transport
        );
        relay.wait_for_close().await;
    }
}

#[tokio::test]
async fn timeout_and_cancellation_release_both_ready_and_pending_sockets() {
    for cancel in [true, false] {
        let (ready, stalled) = oneshot::channel();
        let mut relay = Relay::start_specs(
            CallerConfig {
                timeout: if cancel {
                    GUARD
                } else {
                    Duration::from_secs(1)
                },
                ..CallerConfig::default()
            },
            vec![Session::Http2, Session::StallTls(ready)],
        )
        .await;
        {
            let mut setup = std::pin::pin!(relay.caller.connect_http2_pool(2));
            tokio::select! {
                result = &mut setup => panic!("setup finished before second TLS handshake: {result:?}"),
                result = stalled => result.unwrap(),
            }
            if !cancel {
                assert_eq!(setup.await.unwrap_err(), CallerError::Timeout);
            }
        }
        relay.wait_for_close().await;
    }
}
