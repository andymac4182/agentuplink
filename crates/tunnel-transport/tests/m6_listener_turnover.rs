//! M6-C193: connection turnover while a public listener is full.
//!
//! Before the fix a listener permit was held for a whole keep-alive
//! connection, and a busy keep-alive connection never closed, so while one
//! client's keep-alive flood held every permit, a client that connected later
//! was refused `503 CONNECTION_LIMIT` for the whole flood.  Under pressure (a
//! connection arriving with every permit held within the last second) a
//! served connection that has used its budget is now closed after its current
//! response: `Connection: close` on HTTP/1.1, GOAWAY on HTTP/2; and a
//! connection over the limit waits briefly for a freed permit before it is
//! refused, so the permit reaches a waiting client.  These tests use real TCP
//! sockets and real TLS 1.3 handshakes.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Router,
    body::Body,
    extract::Request,
    http::{HeaderValue, StatusCode, header},
    response::Response,
    routing::{any, get},
};
use mesh_test_support::http1::{closed_within, get_http1, read_http1};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    AcceptedSocketDiagnostics, AcceptedSocketOptions, ListenerCapacity, ListenerTimeouts,
    ListenerTurnover, require_root_certificates, serve_with_listener_options,
};

const SERVER_NAME: &str = "localhost";
const QUICK_BODY: &str = "quick-ok";
/// Chunks the slow route streams, one every [`SLOW_CHUNK_GAP`].
const SLOW_CHUNKS: usize = 12;
const SLOW_CHUNK_GAP: Duration = Duration::from_millis(200);
const SLOW_CHUNK: &[u8] = b"synthetic-slow-chunk\n";

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// Deadlines long enough that idle keep-alive connections keep their permits
/// for the whole test.
fn holding_timeouts() -> ListenerTimeouts {
    ListenerTimeouts {
        handshake_timeout: Duration::from_secs(10),
        pre_request_timeout: Duration::from_secs(60),
        http1_header_read_timeout: Duration::from_secs(60),
    }
}

fn slow_body() -> Body {
    let chunks = futures_util::stream::unfold(0_usize, |sent| async move {
        if sent == SLOW_CHUNKS {
            return None;
        }
        tokio::time::sleep(SLOW_CHUNK_GAP).await;
        Some((
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(SLOW_CHUNK)),
            sent + 1,
        ))
    });
    Body::from_stream(chunks)
}

/// More than the sockets of both ends take without anyone reading.
const BIG_BODY: usize = 32 * 1024 * 1024;
/// Three times the age budget of the tests that use it.
const QUIET: Duration = Duration::from_secs(3);

/// An event stream on which nothing happens for a while.
fn quiet_body() -> Body {
    Body::from_stream(futures_util::stream::unfold(0, |sent| async move {
        if sent == 2 {
            return None;
        }
        if sent == 1 {
            tokio::time::sleep(QUIET).await;
        }
        Some((
            Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"event\n")),
            sent + 1,
        ))
    }))
}

async fn late_answer() -> &'static str {
    tokio::time::sleep(QUIET).await;
    QUICK_BODY
}

/// A raw upgrade that echoes bytes, standing in for a WebSocket: what matters
/// is the `101` and that the upgraded stream outlives the turnover budget.
async fn echo_upgrade(mut request: Request) -> Response {
    let upgrade = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        let Ok(upgraded) = upgrade.await else { return };
        let mut io = hyper_util::rt::TokioIo::new(upgraded);
        let mut buffer = [0_u8; 256];
        while let Ok(read) = io.read(&mut buffer).await {
            if read == 0 || io.write_all(&buffer[..read]).await.is_err() {
                break;
            }
        }
    });
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
    response
        .headers_mut()
        .insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    response
        .headers_mut()
        .insert(header::UPGRADE, HeaderValue::from_static("synthetic-echo"));
    response
}

/// Stands in for the relay's check of a token.
async fn show_who_it_is(request: Request, next: axum::middleware::Next) -> Response {
    if request.uri().query() == Some("known")
        && let Some(standing) = request
            .extensions()
            .get::<tunnel_transport::ConnectionStanding>()
        && !standing.has_shown_who_it_is()
    {
        let mut refusal = Response::new(Body::empty());
        *refusal.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        return refusal;
    }
    next.run(request).await
}

struct Fixture {
    address: SocketAddr,
    http1: Arc<rustls::ClientConfig>,
    http2: Arc<rustls::ClientConfig>,
    diagnostics: AcceptedSocketDiagnostics,
    cancel: CancellationToken,
    server: tokio::task::JoinHandle<Result<(), tunnel_transport::TransportError>>,
}

impl Fixture {
    async fn start(
        capacity: ListenerCapacity,
        turnover: Option<ListenerTurnover>,
    ) -> TestResult<Self> {
        Self::start_with(AcceptedSocketOptions {
            capacity,
            turnover,
            ..AcceptedSocketOptions::default()
        })
        .await
    }

    /// Connections without a request for a path with `?known` give their
    /// place to a new one.
    async fn start_with_room(
        listener: &'static str,
        places: usize,
        turnover: ListenerTurnover,
    ) -> TestResult<Self> {
        Self::start_with(AcceptedSocketOptions {
            listener: Some(listener),
            capacity: full(places),
            turnover: Some(turnover),
            strangers_make_room: true,
            ..AcceptedSocketOptions::default()
        })
        .await
    }

    async fn start_with(options: AcceptedSocketOptions) -> TestResult<Self> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "M6 listener turnover fixture");
        params
            .subject_alt_names
            .push(SanType::DnsName(SERVER_NAME.try_into()?));
        let certificate = params.self_signed(&key)?;
        let certificate_pem = certificate.pem();
        let server_config = tunnel_transport::load_server_config_from_pem(
            certificate_pem.as_bytes(),
            key.serialize_pem().as_bytes(),
            None,
        )?;
        let client = |alpn: &[u8]| -> TestResult<Arc<rustls::ClientConfig>> {
            let roots = require_root_certificates(certificate_pem.as_bytes())?;
            let mut config = rustls::ClientConfig::builder_with_provider(
                rustls::crypto::aws_lc_rs::default_provider().into(),
            )
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
            config.alpn_protocols = vec![alpn.to_vec()];
            Ok(Arc::new(config))
        };

        let router = Router::new()
            .route("/quick", get(|| async { QUICK_BODY }))
            .route("/slow", get(|| async { Response::new(slow_body()) }))
            .route("/quiet", get(|| async { Response::new(quiet_body()) }))
            .route("/late", get(late_answer))
            .route(
                "/upload",
                axum::routing::post(|body: String| async { body }),
            )
            .route("/big", get(|| async { vec![7_u8; BIG_BODY] }))
            .route("/upgrade", any(echo_upgrade))
            .layer(axum::middleware::from_fn(show_who_it_is));
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let diagnostics = AcceptedSocketDiagnostics::new();
        let cancel = CancellationToken::new();
        let server = tokio::spawn(serve_with_listener_options(
            listener,
            router,
            server_config,
            cancel.clone(),
            AcceptedSocketOptions {
                diagnostics: Some(diagnostics.clone()),
                ..options
            },
            holding_timeouts(),
        ));
        Ok(Self {
            address,
            http1: client(b"http/1.1")?,
            http2: client(b"h2")?,
            diagnostics,
            cancel,
            server,
        })
    }

    async fn connect(&self) -> std::io::Result<TlsStream<TcpStream>> {
        connect(self.address, self.http1.clone()).await
    }

    async fn shutdown(self) -> TestResult {
        self.cancel.cancel();
        let result = timeout(Duration::from_secs(20), self.server)
            .await
            .map_err(|_| "listener did not join after cancellation")??;
        result?;
        Ok(())
    }
}

async fn connect(
    address: SocketAddr,
    config: Arc<rustls::ClientConfig>,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(address).await?;
    TlsConnector::from(config)
        .connect(SERVER_NAME.try_into().expect("fixture server name"), tcp)
        .await
}

/// Keep the listener under pressure: a connection over the limit every
/// 50 ms, each answered `503` and closed.  Stops with `stop`.
fn keep_pressure(fixture: &Fixture, stop: CancellationToken) -> tokio::task::JoinHandle<usize> {
    let address = fixture.address;
    let config = fixture.http1.clone();
    tokio::spawn(async move {
        let mut refused = 0;
        while !stop.is_cancelled() {
            if let Ok(mut stream) = connect(address, config.clone()).await
                && let Ok(response) = get_http1(&mut stream, "/quick").await
                && response.status == 503
            {
                refused += 1;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        refused
    })
}

async fn wait_for(what: &str, bound: Duration, mut done: impl FnMut() -> bool) -> TestResult {
    let deadline = Instant::now() + bound;
    while !done() {
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for {what}").into());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Ok(())
}

/// The owner-decided acceptance of M6-C193, at small scale: a keep-alive
/// flood holds every permit and keeps more connections arriving (so the
/// listener is under pressure); a client that connects during the flood is
/// served within a bounded time.
///
/// Red before the fix: the flood's served connections never closed, so the
/// late client was refused `CONNECTION_LIMIT` on every attempt until the
/// bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_pressure_a_late_client_is_served_while_a_flood_holds_every_permit() -> TestResult {
    let fixture = Fixture::start(
        ListenerCapacity {
            max_connections: 4,
            refusal_margin: 2,
            ..ListenerCapacity::default()
        },
        Some(ListenerTurnover {
            max_age: Duration::from_secs(1),
            max_requests: 1_000_000,
        }),
    )
    .await?;

    // Six closed-loop flood workers that ignore Retry-After: four hold the
    // four permits with busy keep-alive connections, two are refused and
    // reconnect at once.  Each reconnects when its connection is closed.
    let stop = CancellationToken::new();
    let flood_served = Arc::new(AtomicUsize::new(0));
    let flood_holding = Arc::new(AtomicUsize::new(0));
    let mut flood = Vec::new();
    for _ in 0..6 {
        let (address, config) = (fixture.address, fixture.http1.clone());
        let (stop, served, holding) = (stop.clone(), flood_served.clone(), flood_holding.clone());
        flood.push(tokio::spawn(async move {
            while !stop.is_cancelled() {
                let Ok(mut stream) = connect(address, config.clone()).await else {
                    continue;
                };
                let mut counted = false;
                while !stop.is_cancelled() {
                    let Ok(response) = get_http1(&mut stream, "/quick").await else {
                        break;
                    };
                    if response.status != 200 {
                        break;
                    }
                    if !counted {
                        holding.fetch_add(1, Ordering::AcqRel);
                        counted = true;
                    }
                    served.fetch_add(1, Ordering::AcqRel);
                    if response.closes() {
                        break;
                    }
                }
                if counted {
                    holding.fetch_sub(1, Ordering::AcqRel);
                }
            }
        }));
    }
    wait_for(
        "the flood to hold every permit",
        Duration::from_secs(10),
        || {
            flood_holding.load(Ordering::Acquire) == 4
                && fixture.diagnostics.capacity_refusals() > 0
        },
    )
    .await?;

    // The late client: one request per attempt, a new connection after each
    // refusal, 20 ms apart.
    let started = Instant::now();
    let bound = Duration::from_secs(10);
    let mut refusals = 0_usize;
    let served_after = loop {
        assert!(
            started.elapsed() < bound,
            "the late client was refused {refusals} times and never served in {bound:?} \
             (flood served {}, recycled {})",
            flood_served.load(Ordering::Acquire),
            fixture.diagnostics.fairness_recycles()
        );
        if let Ok(mut stream) = fixture.connect().await
            && let Ok(response) = get_http1(&mut stream, "/quick").await
        {
            if response.status == 200 {
                assert_eq!(response.body, QUICK_BODY.as_bytes());
                break started.elapsed();
            }
            assert_eq!(response.status, 503, "{}", response.head);
            refusals += 1;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    let recycled = fixture.diagnostics.fairness_recycles();
    assert!(recycled > 0, "served without any turnover");
    assert!(
        tunnel_transport::listener_fairness()
            .iter()
            .any(|listener| listener.listener == "unnamed" && listener.recycled > 0),
        "the process-wide turnover counter did not move"
    );
    eprintln!(
        "M6-C193 late client served after {served_after:?} and {refusals} refusals; \
         flood served {}, connections recycled {recycled}, capacity refusals {}",
        flood_served.load(Ordering::Acquire),
        fixture.diagnostics.capacity_refusals()
    );

    stop.cancel();
    for worker in flood {
        let _ = timeout(Duration::from_secs(10), worker).await;
    }
    fixture.shutdown().await
}

/// Normal operation is unchanged: with every permit held but no connection
/// refused, keep-alive connections are never recycled, however old they are
/// or however many requests they serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_pressure_nothing_is_recycled() -> TestResult {
    let fixture = Fixture::start(
        ListenerCapacity {
            max_connections: 4,
            refusal_margin: 2,
            ..ListenerCapacity::default()
        },
        Some(ListenerTurnover {
            max_age: Duration::from_secs(1),
            max_requests: 5,
        }),
    )
    .await?;
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(fixture.connect().await?);
    }
    // 20 requests per connection over about 2.4 s: past both budgets.
    for _ in 0..20 {
        for stream in &mut held {
            let response = get_http1(stream, "/quick").await?;
            assert_eq!(response.status, 200, "{}", response.head);
            assert!(
                !response.closes(),
                "a connection was recycled with no pressure: {}",
                response.head
            );
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    assert_eq!(fixture.diagnostics.capacity_refusals(), 0);
    assert_eq!(fixture.diagnostics.fairness_recycles(), 0);
    drop(held);
    fixture.shutdown().await
}

/// A long HTTP/1.1 response is never cut: a connection past its budget under
/// pressure has its streaming response marked `Connection: close`, receives
/// the whole body, and only then is closed.  A `101` upgrade is never marked,
/// and the upgraded stream keeps working past the budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_turnover_never_cuts_a_response_or_an_upgrade() -> TestResult {
    let fixture = Fixture::start(
        ListenerCapacity {
            max_connections: 2,
            refusal_margin: 1,
            ..ListenerCapacity::default()
        },
        Some(ListenerTurnover {
            max_age: Duration::from_secs(2),
            max_requests: 1_000_000,
        }),
    )
    .await?;
    let mut streaming = fixture.connect().await?;
    let mut upgrading = fixture.connect().await?;
    let stop = CancellationToken::new();
    let pressure = keep_pressure(&fixture, stop.clone());
    wait_for("pressure", Duration::from_secs(10), || {
        fixture.diagnostics.capacity_refusals() > 0
    })
    .await?;
    // Both are used once more, too early for turnover, so that neither is
    // without work for long. The pressure is half a second old by now.
    tokio::time::sleep(Duration::from_millis(200)).await;
    for stream in [&mut streaming, &mut upgrading] {
        assert!(!get_http1(stream, "/quick").await?.closes());
    }
    // Both connections are now past their age budget under pressure.
    tokio::time::sleep(Duration::from_millis(1_400)).await;

    let upgrade = format!(
        "GET /upgrade HTTP/1.1\r\nHost: {SERVER_NAME}\r\nConnection: upgrade\r\nUpgrade: synthetic-echo\r\n\r\n"
    );
    upgrading.write_all(upgrade.as_bytes()).await?;
    upgrading.flush().await?;
    let switched = timeout(Duration::from_secs(10), read_http1(&mut upgrading)).await??;
    assert_eq!(switched.status, 101, "{}", switched.head);
    assert!(
        !switched.closes(),
        "a 101 was marked for turnover: {}",
        switched.head
    );

    let slow = timeout(Duration::from_secs(20), get_http1(&mut streaming, "/slow")).await??;
    assert_eq!(slow.status, 200, "{}", slow.head);
    assert!(
        slow.closes(),
        "the budget-spent connection was not marked: {}",
        slow.head
    );
    assert_eq!(
        slow.body,
        SLOW_CHUNK.repeat(SLOW_CHUNKS),
        "the streaming response was cut"
    );
    assert!(
        closed_within(&mut streaming, Duration::from_secs(5)).await,
        "the recycled connection stayed open after its response"
    );

    // The upgraded stream outlives the budget and keeps echoing.
    for round in 0..3 {
        tokio::time::sleep(Duration::from_millis(600)).await;
        let message = format!("synthetic-upgrade-{round}");
        upgrading.write_all(message.as_bytes()).await?;
        upgrading.flush().await?;
        let mut echoed = vec![0_u8; message.len()];
        timeout(Duration::from_secs(5), upgrading.read_exact(&mut echoed)).await??;
        assert_eq!(echoed, message.as_bytes(), "the upgraded stream was cut");
    }
    assert!(fixture.diagnostics.fairness_recycles() >= 1);

    stop.cancel();
    let _ = timeout(Duration::from_secs(10), pressure).await;
    drop(upgrading);
    fixture.shutdown().await
}

/// HTTP/2 turnover is a graceful GOAWAY: a stream already in flight when the
/// connection is chosen runs to its end, a new stream is not accepted, and
/// the connection then closes and frees its permit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_turnover_sends_goaway_and_lets_streams_finish() -> TestResult {
    use http_body_util::BodyExt;

    let fixture = Fixture::start(
        ListenerCapacity {
            max_connections: 2,
            refusal_margin: 1,
            ..ListenerCapacity::default()
        },
        Some(ListenerTurnover {
            max_age: Duration::from_secs(1),
            max_requests: 1_000_000,
        }),
    )
    .await?;
    let tls = connect(fixture.address, fixture.http2.clone()).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, connection) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tls),
    )
    .await?;
    let connection_closed = Arc::new(AtomicBool::new(false));
    let driver = {
        let closed = connection_closed.clone();
        tokio::spawn(async move {
            let _ = connection.await;
            closed.store(true, Ordering::Release);
        })
    };
    let request = |path: &str| {
        http::Request::builder()
            .uri(format!("https://{SERVER_NAME}{path}"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .expect("request")
    };
    // The second permit is held by a plain HTTP/1.1 connection.
    let mut other = fixture.connect().await?;
    assert_eq!(get_http1(&mut other, "/quick").await?.status, 200);

    // Before pressure: a quick request, and the slow stream starts.
    assert_eq!(sender.send_request(request("/quick")).await?.status(), 200);
    let slow = sender.send_request(request("/slow")).await?;
    assert_eq!(slow.status(), 200);
    let slow_body = tokio::spawn(async move { slow.into_body().collect().await });

    // Work keeps the other place taken.
    let other = tokio::spawn(async move {
        let _ = get_http1(&mut other, "/late").await;
        other
    });
    let stop = CancellationToken::new();
    let pressure = keep_pressure(&fixture, stop.clone());
    wait_for("pressure", Duration::from_secs(10), || {
        fixture.diagnostics.capacity_refusals() > 0
    })
    .await?;
    tokio::time::sleep(Duration::from_millis(1_300)).await;

    // A response past the budget chooses this connection: GOAWAY.
    let quick = sender.send_request(request("/quick")).await?;
    assert_eq!(quick.status(), 200);
    wait_for("the turnover", Duration::from_secs(5), || {
        fixture.diagnostics.fairness_recycles() >= 1
    })
    .await?;
    // The in-flight stream still completes in full.
    let body = timeout(Duration::from_secs(20), slow_body)
        .await
        .map_err(|_| "the in-flight stream never finished")???
        .to_bytes();
    assert_eq!(
        body,
        SLOW_CHUNK.repeat(SLOW_CHUNKS),
        "GOAWAY cut the stream"
    );
    // Then the connection closes, and it takes no new stream.
    wait_for(
        "the HTTP/2 connection to close",
        Duration::from_secs(10),
        || connection_closed.load(Ordering::Acquire),
    )
    .await?;
    assert!(
        sender.send_request(request("/quick")).await.is_err(),
        "a GOAWAY connection accepted a new stream"
    );

    stop.cancel();
    let _ = timeout(Duration::from_secs(10), pressure).await;
    let _ = driver.await;
    drop(other.await?);
    fixture.shutdown().await
}

/// The hand-off: a connection accepted over the limit waits (before TLS) for
/// a freed permit and is then served, not refused; one that waits longer than
/// the hand-off bound is refused `503` exactly as before.
///
/// Red without the hand-off: the waiting connection was answered `503` at
/// once, and a permit freed by turnover went to whichever connection the
/// listener accepted next -- in the flood test above, 80 of 80 recycled
/// permits in 20 s went back to flood workers and the late client was refused
/// 855 times out of 855 (`red-no-handoff` before this test existed).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connection_over_the_limit_gets_a_permit_freed_while_it_waits() -> TestResult {
    let fixture = Fixture::start(
        ListenerCapacity {
            max_connections: 1,
            refusal_margin: 2,
            ..ListenerCapacity::default()
        },
        Some(ListenerTurnover::default()),
    )
    .await?;
    let mut holder = fixture.connect().await?;
    assert_eq!(get_http1(&mut holder, "/quick").await?.status, 200);

    // Past the hand-off bound with the permit still held: the documented 503.
    let started = Instant::now();
    let mut refused = fixture.connect().await?;
    let response = get_http1(&mut refused, "/quick").await?;
    assert_eq!(response.status, 503, "{}", response.head);
    assert!(
        started.elapsed() >= tunnel_transport::HANDOFF_WAIT - Duration::from_millis(50),
        "refused before the hand-off wait: {:?}",
        started.elapsed()
    );
    assert_eq!(fixture.diagnostics.capacity_refusals(), 1);

    // A connection that arrives while full, then a permit frees within the
    // wait: it is served.
    let (address, config) = (fixture.address, fixture.http1.clone());
    let waiting = tokio::spawn(async move {
        let mut stream = connect(address, config).await?;
        get_http1(&mut stream, "/quick").await
    });
    tokio::time::sleep(tunnel_transport::HANDOFF_WAIT / 3).await;
    assert!(
        !waiting.is_finished(),
        "the waiting connection was answered"
    );
    drop(holder);
    let response = timeout(Duration::from_secs(10), waiting).await???;
    assert_eq!(response.status, 200, "{}", response.head);
    assert_eq!(response.body, QUICK_BODY.as_bytes());
    assert_eq!(fixture.diagnostics.fairness_handoffs(), 1);
    assert_eq!(fixture.diagnostics.capacity_refusals(), 1);
    fixture.shutdown().await
}

/// M6-C193 review (B2): each connection's turnover age is drawn between 50%
/// and 100% of `max_age`, so connections that were all open when pressure
/// began are recycled spread over that range, not in one burst.
///
/// Red with a fixed age: all eight first recycles landed within one request
/// interval of each other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn turnover_of_connections_open_before_pressure_is_spread_out() -> TestResult {
    const HOLDERS: usize = 8;
    let max_age = Duration::from_secs(2);
    let fixture = Fixture::start(
        ListenerCapacity {
            max_connections: HOLDERS,
            refusal_margin: 2,
            ..ListenerCapacity::default()
        },
        Some(ListenerTurnover {
            max_age,
            max_requests: 1_000_000,
        }),
    )
    .await?;
    let mut held = Vec::new();
    for _ in 0..HOLDERS {
        let mut stream = fixture.connect().await?;
        assert_eq!(get_http1(&mut stream, "/quick").await?.status, 200);
        held.push(stream);
    }
    // The episode starts with the first pressure connection's arrival, no
    // earlier than this instant (its refusal comes 500 ms later, after the
    // hand-off wait).
    let pressure_began = Instant::now();
    let stop = CancellationToken::new();
    let pressure = keep_pressure(&fixture, stop.clone());

    // Each holder keeps requesting until its connection is marked; the time
    // it is marked is its first recycle.  It then reconnects and keeps
    // holding a permit, as a flood would, so the listener stays full.
    let mut workers = Vec::new();
    for mut stream in held {
        let (address, config, stop) = (fixture.address, fixture.http1.clone(), stop.clone());
        let (first, first_recycle) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut first = Some(first);
            while !stop.is_cancelled() {
                match get_http1(&mut stream, "/quick").await {
                    Ok(response) if response.status == 200 && !response.closes() => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    Ok(response) if response.closes() => {
                        if let Some(first) = first.take() {
                            let _ = first.send(Instant::now());
                        }
                    }
                    _ => tokio::time::sleep(Duration::from_millis(20)).await,
                }
                let Ok(next) = connect(address, config.clone()).await else {
                    continue;
                };
                stream = next;
            }
        });
        workers.push(first_recycle);
    }
    let mut recycled_at = Vec::new();
    for worker in workers {
        let at = timeout(max_age * 3, worker)
            .await
            .map_err(|_| "a holder was never recycled under pressure")??;
        recycled_at.push(at.saturating_duration_since(pressure_began));
    }
    recycled_at.sort();
    let spread = recycled_at[HOLDERS - 1] - recycled_at[0];
    eprintln!("M6-C193 first recycles after pressure began: {recycled_at:?}; spread {spread:?}");
    assert!(
        spread >= max_age / 10,
        "first recycles were not spread out: {recycled_at:?}"
    );
    assert!(
        recycled_at[0] >= max_age / 2,
        "a connection recycled before half its max age: {recycled_at:?}"
    );

    stop.cancel();
    let _ = timeout(Duration::from_secs(10), pressure).await;
    fixture.shutdown().await
}

/// An HTTP/2 connection that asks for `path` on `streams` streams and leaves
/// the answers no room at all.
async fn ask_without_room(
    fixture: &Fixture,
    path: &str,
    streams: u32,
) -> TestResult<TlsStream<TcpStream>> {
    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let length = u32::try_from(payload.len()).expect("a short frame");
        let mut frame = length.to_be_bytes()[1..].to_vec();
        frame.extend([kind, flags]);
        frame.extend(stream.to_be_bytes());
        frame.extend(payload);
        frame
    }
    let mut request = Vec::new();
    for (name, value) in [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", SERVER_NAME),
        (":path", path),
    ] {
        request.push(0);
        for part in [name, value] {
            request.push(u8::try_from(part.len()).expect("a short header"));
            request.extend(part.as_bytes());
        }
    }
    let mut tls = connect(fixture.address, fixture.http2.clone()).await?;
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    // SETTINGS_INITIAL_WINDOW_SIZE = 0
    bytes.extend(frame(4, 0, 0, &[0, 4, 0, 0, 0, 0]));
    for stream in 0..streams {
        bytes.extend(frame(1, 5, 2 * stream + 1, &request));
    }
    tls.write_all(&bytes).await?;
    tls.flush().await?;
    Ok(tls)
}

fn full(places: usize) -> ListenerCapacity {
    ListenerCapacity {
        max_connections: places,
        refusal_margin: 2,
        ..ListenerCapacity::default()
    }
}

const ONE_SECOND: ListenerTurnover = ListenerTurnover {
    max_age: Duration::from_secs(1),
    max_requests: 1_000_000,
};

/// Connections without work do not keep a full listener's places, whatever
/// they were doing before: idle ones, and ones whose client takes nothing of
/// a small or a large answer. Nothing has to happen on them for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_pressure_a_connection_without_work_gives_its_place_up() -> TestResult {
    use http_body_util::BodyExt;

    let fixture = Fixture::start(full(6), Some(ONE_SECOND)).await?;
    let mut idle_http1 = fixture.connect().await?;
    assert_eq!(get_http1(&mut idle_http1, "/quick").await?.status, 200);
    let tls = connect(fixture.address, fixture.http2.clone()).await?;
    let (mut idle_http2, driver) = hyper::client::conn::http2::handshake(
        hyper_util::rt::TokioExecutor::new(),
        hyper_util::rt::TokioIo::new(tls),
    )
    .await?;
    let driver = tokio::spawn(driver);
    let request = http::Request::builder()
        .uri(format!("https://{SERVER_NAME}/quick"))
        .body(http_body_util::Empty::<bytes::Bytes>::new())?;
    let answer = idle_http2.send_request(request).await?;
    assert_eq!(answer.into_body().collect().await?.to_bytes(), QUICK_BODY);
    let mut reads_nothing = fixture.connect().await?;
    reads_nothing
        .write_all(format!("GET /big HTTP/1.1\r\nHost: {SERVER_NAME}\r\n\r\n").as_bytes())
        .await?;
    reads_nothing.flush().await?;
    let _held = (
        ask_without_room(&fixture, "/quick", 1).await?,
        ask_without_room(&fixture, "/quick", 90).await?,
        ask_without_room(&fixture, "/big", 1).await?,
    );
    // Without pressure they may stay for as long as they like.
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(fixture.diagnostics.fairness_recycles(), 0);

    // Six clients want in, and hold what they get for the rest of the test.
    let started = Instant::now();
    let mut served = Vec::new();
    while served.len() < 6 {
        assert!(
            started.elapsed() < Duration::from_secs(12),
            "only {} of six places were given up",
            served.len()
        );
        if let Ok(mut stream) = fixture.connect().await
            && let Ok(answer) = get_http1(&mut stream, "/quick").await
            && answer.status == 200
        {
            // Busy ones, so that they are not the next without work.
            served.push(tokio::spawn(async move {
                let _ = get_http1(&mut stream, "/slow").await;
                stream
            }));
        }
    }
    assert!(fixture.diagnostics.fairness_recycles() >= 6);
    timeout(Duration::from_secs(5), driver).await???;
    for stream in served {
        drop(stream.await?);
    }
    fixture.shutdown().await
}

/// Work keeps a connection: a quiet event stream, an answer that takes its
/// time, an upload whose client pauses, and a download that its client takes
/// slowly but steadily. All are three times as old as the budget at their end,
/// and whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_pressure_work_is_never_cut() -> TestResult {
    use http_body_util::BodyExt;

    let fixture = Fixture::start(full(4), Some(ONE_SECOND)).await?;
    let tls = connect(fixture.address, fixture.http2.clone()).await?;
    let (sender, driver) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .initial_stream_window_size(64 * 1024)
            .handshake(hyper_util::rt::TokioIo::new(tls))
            .await?;
    let driver = tokio::spawn(driver);
    let mut http1 = Vec::new();
    for path in ["/quiet", "/late"] {
        let mut stream = fixture.connect().await?;
        http1.push(tokio::spawn(async move {
            timeout(Duration::from_secs(20), get_http1(&mut stream, path))
                .await
                .map_err(|_| std::io::Error::other("no answer"))?
        }));
    }
    let ask = |path: &str| {
        let mut sender = sender.clone();
        let request = http::Request::builder()
            .uri(format!("https://{SERVER_NAME}{path}"))
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .expect("request");
        async move { sender.send_request(request).await }
    };
    // A client that pauses in the middle of what it sends.
    let mut uploading = fixture.connect().await?;
    let upload = tokio::spawn(async move {
        uploading
            .write_all(b"POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 8\r\n\r\nfour")
            .await?;
        uploading.flush().await?;
        tokio::time::sleep(QUIET).await;
        uploading.write_all(b"more").await?;
        uploading.flush().await?;
        read_http1(&mut uploading).await
    });
    let quiet = tokio::spawn(ask("/quiet"));
    let late = tokio::spawn(ask("/late"));
    let stop = CancellationToken::new();
    let pressure = keep_pressure(&fixture, stop.clone());
    let quiet = quiet.await??.into_body().collect().await?.to_bytes();
    assert_eq!(quiet, "event\nevent\n");
    let late = late.await??.into_body().collect().await?.to_bytes();
    assert_eq!(late, QUICK_BODY);
    let answers = [http1.remove(0).await??, http1.remove(0).await??];
    assert!(String::from_utf8_lossy(&answers[0].body).contains("event"));
    assert_eq!(answers[1].body, QUICK_BODY.as_bytes());
    assert_eq!(upload.await??.body, b"fourmore");
    let _ = driver.await;

    // About 32 KiB every 300 ms, for longer than three budgets.
    let tls = connect_when_served(&fixture).await?;
    let (mut sender, driver) =
        hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
            .initial_stream_window_size(64 * 1024)
            .handshake(hyper_util::rt::TokioIo::new(tls))
            .await?;
    let driver = tokio::spawn(driver);
    let request = http::Request::builder()
        .uri(format!("https://{SERVER_NAME}/big"))
        .body(http_body_util::Empty::<bytes::Bytes>::new())?;
    let answer = sender.send_request(request).await?;
    assert_eq!(answer.status(), 200);
    let mut body = answer.into_body();
    let (started, mut taken) = (Instant::now(), 0);
    while started.elapsed() < QUIET + Duration::from_secs(1) {
        let frame = body.frame().await.ok_or("the answer was cut")??;
        taken += frame.data_ref().map_or(0, bytes::Bytes::len);
        if taken >= 32 * 1024 {
            taken = 0;
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
    stop.cancel();
    let _ = pressure.await;
    drop((body, sender));
    let _ = driver.await;
    fixture.shutdown().await
}

/// An HTTP/2 connection that got a place, tried for until there is one.
async fn connect_when_served(fixture: &Fixture) -> TestResult<TlsStream<TcpStream>> {
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(10) {
        let before = fixture.diagnostics.capacity_refusals();
        let tls = connect(fixture.address, fixture.http2.clone()).await?;
        if fixture.diagnostics.capacity_refusals() == before {
            return Ok(tls);
        }
    }
    Err("never got a place".into())
}

/// One client that comes back only now and then gets in at its first try once
/// the others are without work for long enough: they are not looked at on a
/// timer that would have to fall into the moment after its arrival.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_single_arrival_is_enough_for_an_idle_place() -> TestResult {
    let fixture = Fixture::start(full(2), Some(ONE_SECOND)).await?;
    let mut idle = Vec::new();
    for _ in 0..2 {
        let mut stream = fixture.connect().await?;
        assert_eq!(get_http1(&mut stream, "/quick").await?.status, 200);
        idle.push(stream);
    }
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let mut late = fixture.connect().await?;
    assert_eq!(get_http1(&mut late, "/quick").await?.status, 200);
    assert_eq!(fixture.diagnostics.capacity_refusals(), 0);
    drop((idle, late));
    fixture.shutdown().await
}

/// Long enough that nothing gives way for want of work.
const TEN_MINUTES: ListenerTurnover = ListenerTurnover {
    max_age: Duration::from_secs(600),
    max_requests: 1_000_000,
};

/// How long the listener lets a connection stay without knowing who it is
/// from, and a little.
const TIME_TO_SHOW: Duration = Duration::from_millis(2_100);

async fn ask_known(fixture: &Fixture) -> TestResult<(u16, TlsStream<TcpStream>)> {
    let mut stream = fixture.connect().await?;
    let status = get_http1(&mut stream, "/quick?known").await?.status;
    Ok((status, stream))
}

/// Whatever strangers do with their connections, a caller gets a place at its
/// first try. Once callers hold them all, they keep them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn strangers_give_their_places_to_callers_and_callers_keep_theirs() -> TestResult {
    let fixture = Fixture::start_with_room("strangers", 5, TEN_MINUTES).await?;
    // One that says nothing, one that only shakes hands, one that has asked
    // for something, one that takes nothing and one that never stops asking.
    let silent = TcpStream::connect(fixture.address).await?;
    let hands = fixture.connect().await?;
    let mut asked = fixture.connect().await?;
    assert_eq!(get_http1(&mut asked, "/quick").await?.status, 200);
    let takes_nothing = ask_without_room(&fixture, "/big", 90).await?;
    let mut busy = fixture.connect().await?;
    let busy = tokio::spawn(async move {
        let mut answers = 0;
        while get_http1(&mut busy, "/quick").await.is_ok() {
            answers += 1;
        }
        answers
    });
    tokio::time::sleep(TIME_TO_SHOW).await;
    let mut callers = Vec::new();
    for caller in 0..5 {
        let started = Instant::now();
        let (status, stream) = ask_known(&fixture).await?;
        assert_eq!(status, 200, "caller {caller}");
        assert!(started.elapsed() < Duration::from_millis(500));
        callers.push(stream);
    }
    assert!(busy.await? > 0);
    drop((silent, hands, asked, takes_nothing));
    for _ in 0..2 {
        assert_eq!(ask_known(&fixture).await?.0, 503, "all are callers' now");
    }
    for stream in &mut callers {
        assert_eq!(get_http1(stream, "/quick").await?.status, 200);
    }
    drop(callers);
    fixture.shutdown().await
}

/// A browser opens a connection and asks on it a second later, while others
/// come in all the time: it is served. What it has upgraded is never cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_has_time_to_show_who_it_is() -> TestResult {
    let fixture = Fixture::start_with_room("time-to-show", 4, TEN_MINUTES).await?;
    let mut upgraded = fixture.connect().await?;
    upgraded
        .write_all(
            format!(
                "GET /upgrade?known HTTP/1.1\r\nHost: {SERVER_NAME}\r\n\
                 Connection: upgrade\r\nUpgrade: synthetic-echo\r\n\r\n"
            )
            .as_bytes(),
        )
        .await?;
    upgraded.flush().await?;
    assert_eq!(read_http1(&mut upgraded).await?.status, 101);
    let stop = CancellationToken::new();
    let mut others = Vec::new();
    for _ in 0..8 {
        let (address, stop) = (fixture.address, stop.clone());
        others.push(tokio::spawn(async move {
            while !stop.is_cancelled() {
                if let Ok(mut stream) = TcpStream::connect(address).await {
                    let _ = timeout(Duration::from_secs(4), stream.read(&mut [0; 16])).await;
                }
            }
        }));
    }
    let mut served = 0;
    let started = Instant::now();
    while served < 3 {
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "{served} served"
        );
        let refused = fixture.diagnostics.capacity_refusals();
        let Ok(mut early) = fixture.connect().await else {
            continue;
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        match get_http1(&mut early, "/quick?known").await {
            Ok(answer) if answer.status == 200 => served += 1,
            Ok(answer) => assert_eq!(answer.status, 503, "{}", answer.head),
            Err(error) => assert!(
                fixture.diagnostics.capacity_refusals() > refused,
                "a place was taken back within a second: {error}"
            ),
        }
    }
    stop.cancel();
    for other in others {
        other.await?;
    }
    upgraded.write_all(b"still here").await?;
    upgraded.flush().await?;
    let mut echoed = [0; 10];
    timeout(Duration::from_secs(5), upgraded.read_exact(&mut echoed)).await??;
    assert_eq!(&echoed, b"still here");
    fixture.shutdown().await
}

fn counted(listener: &str) -> (u64, u64) {
    tunnel_transport::listener_fairness()
        .iter()
        .find(|one| one.listener == listener)
        .map_or((0, 0), |one| (one.made_room, one.untaken_answers))
}

/// Strangers first, then a caller without a request. A caller that has paused
/// its download gives way when no one else has for a while, however long it
/// was paused before, and never while there is room.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_paused_answer_of_a_caller_gives_way_last() -> TestResult {
    let fixture = Fixture::start_with_room("paused", 3, ONE_SECOND).await?;
    let paused = ask_without_room(&fixture, "/big?known", 1).await?;
    let (_, mut idle) = ask_known(&fixture).await?;
    let mut stranger = fixture.connect().await?;
    assert_eq!(get_http1(&mut stranger, "/quick").await?.status, 200);
    let (mut paused_read, paused_write) = tokio::io::split(paused);
    let paused_until = tokio::spawn(async move {
        let mut bytes = [0; 1024];
        while paused_read
            .read(&mut bytes)
            .await
            .is_ok_and(|read| read > 0)
        {}
        Instant::now()
    });
    tokio::time::sleep(Duration::from_millis(3_500)).await;
    assert_eq!(fixture.diagnostics.fairness_recycles(), 0);
    let mut served = Vec::new();
    while served.len() < 2 {
        let (status, mut stream) = ask_known(&fixture).await?;
        if status == 200 {
            served.push(tokio::spawn(async move {
                while let Ok(answer) = get_http1(&mut stream, "/slow").await {
                    if answer.closes() {
                        break;
                    }
                }
            }));
        }
    }
    let both = Instant::now();
    assert!(closed_within(&mut idle, Duration::from_secs(1)).await);
    assert!(closed_within(&mut stranger, Duration::from_secs(1)).await);
    assert_eq!(counted("paused"), (1, 0));
    assert!(!paused_until.is_finished(), "the paused answer went first");
    // Busy callers hold the two others, and give them up between two answers.
    // Without that it would take three seconds.
    while counted("paused").1 == 0 {
        assert!(both.elapsed() < Duration::from_secs(25), "never given up");
        let _ = ask_known(&fixture).await;
    }
    assert!(paused_until.await? > both);
    drop(paused_write);
    for stream in served {
        stream.await?;
    }
    fixture.shutdown().await
}
