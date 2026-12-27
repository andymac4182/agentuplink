//! M7-C31 real-socket regressions for bounded listener connection permits.
//!
//! The listener holds one of [`DEFAULT_MAX_CONCURRENT_HANDSHAKES`] permits for
//! the whole HTTP connection.  These tests use actual TCP sockets and actual
//! TLS 1.3 handshakes to prove that a connection which completes the handshake
//! and then sends nothing is closed within the configured pre-request bound and
//! returns its permit, while an in-flight request and a keep-alive connection
//! that already dispatched a request survive well past that bound.

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{Router, routing::get};
use futures_util::{StreamExt, TryStreamExt, stream};
use mesh_test_support::http1::read_response;
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, sleep, timeout},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tokio_util::sync::CancellationToken;
use tunnel_transport::{
    DEFAULT_MAX_CONCURRENT_HANDSHAKES, ListenerTimeouts, require_root_certificates,
    serve_with_listener_options,
};

const SERVER_NAME: &str = "localhost";
const QUICK_BODY: &str = "quick-ok";
const SLOW_BODY: &str = "slow-done";

/// How long a silent connection may stay in the permit-exhaustion fixture. An
/// observation counts only if it was made within this bound, while no silent
/// connection may have been closed yet. A computer that is too slow for one
/// bound gets the next.
const SILENT_BOUNDS: [Duration; 5] = [
    Duration::from_secs(2),
    Duration::from_secs(4),
    Duration::from_secs(8),
    Duration::from_secs(16),
    Duration::from_secs(32),
];
/// Pre-request bound used by the survival fixture, which needs a bound much
/// shorter than the in-flight request it must outlive.
const SURVIVAL_PRE_REQUEST: Duration = Duration::from_millis(300);
const SURVIVAL_HEADER_READ: Duration = Duration::from_millis(250);
/// Duration of the in-flight `/slow` request: five times the survival bound.
const SLOW_REQUEST: Duration = Duration::from_millis(1_500);

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Fixture {
    address: SocketAddr,
    client_config: Arc<rustls::ClientConfig>,
    cancel: CancellationToken,
    server: tokio::task::JoinHandle<Result<(), tunnel_transport::TransportError>>,
}

impl Fixture {
    async fn start(timeouts: ListenerTimeouts) -> TestResult<Self> {
        Self::start_with(timeouts, tunnel_transport::AcceptedSocketOptions::default()).await
    }

    async fn start_with(
        timeouts: ListenerTimeouts,
        options: tunnel_transport::AcceptedSocketOptions,
    ) -> TestResult<Self> {
        let key = KeyPair::generate_for(&rcgen::PKCS_ML_DSA_65)?;
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, "M7 listener permit fixture");
        params
            .subject_alt_names
            .push(SanType::DnsName(SERVER_NAME.try_into()?));
        let certificate = params.self_signed(&key)?;
        let certificate_pem = certificate.pem();
        let private_key_pem = key.serialize_pem();

        let server_config = tunnel_transport::load_server_config_from_pem(
            certificate_pem.as_bytes(),
            private_key_pem.as_bytes(),
            None,
        )?;
        let roots = require_root_certificates(certificate_pem.as_bytes())?;
        let mut client_config = rustls::ClientConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
        client_config.alpn_protocols = vec![b"http/1.1".to_vec()];

        let router = Router::new()
            .route("/quick", get(|| async { QUICK_BODY }))
            .route(
                "/slow",
                get(|| async {
                    sleep(SLOW_REQUEST).await;
                    SLOW_BODY
                }),
            );

        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let address = listener.local_addr()?;
        let cancel = CancellationToken::new();
        let server = tokio::spawn(serve_with_listener_options(
            listener,
            router,
            server_config,
            cancel.clone(),
            options,
            timeouts,
        ));

        Ok(Self {
            address,
            client_config: Arc::new(client_config),
            cancel,
            server,
        })
    }

    /// Complete a real TCP connection and TLS 1.3 handshake without sending a
    /// single application byte.
    async fn handshake(&self) -> std::io::Result<TlsStream<TcpStream>> {
        let tcp = TcpStream::connect(self.address).await?;
        TlsConnector::from(self.client_config.clone())
            .connect(SERVER_NAME.try_into().expect("fixture server name"), tcp)
            .await
    }

    async fn shutdown(self) -> TestResult {
        self.cancel.cancel();
        let result = timeout(Duration::from_secs(5), self.server)
            .await
            .map_err(|_| "listener did not join after cancellation")??;
        result?;
        Ok(())
    }
}

async fn write_request(stream: &mut TlsStream<TcpStream>, path: &str, close: bool) -> TestResult {
    let connection = if close { "close" } else { "keep-alive" };
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: {SERVER_NAME}\r\nConnection: {connection}\r\n\r\n");
    stream.write_all(request.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Whether a further connection gets no answer from the route: at permit
/// capacity the listener answers `503` or drops the socket.
async fn refused_at_capacity(fixture: &Fixture) -> bool {
    !matches!(ask_quick(fixture).await, Ok((_, response)) if response.contains(QUICK_BODY))
}

/// A connection that has asked for `/quick` once and stays open, and what it
/// was told.
async fn ask_quick(fixture: &Fixture) -> TestResult<(TlsStream<TcpStream>, String)> {
    let mut stream = fixture.handshake().await?;
    write_request(&mut stream, "/quick", false).await?;
    let response = read_response(&mut stream).await?;
    Ok((stream, response))
}

/// Take every listener permit again, each with a connection that was served.
/// A client can see its old connection close a moment before the listener has
/// its permit back, so one that is refused comes again.
async fn refill(fixture: &Fixture) -> Vec<TlsStream<TcpStream>> {
    let served = stream::iter(0..DEFAULT_MAX_CONCURRENT_HANDSHAKES).map(|_| async {
        loop {
            match ask_quick(fixture).await {
                Ok((stream, response)) if response.contains(QUICK_BODY) => break stream,
                _ => sleep(Duration::from_millis(10)).await,
            }
        }
    });
    served.buffer_unordered(HANDSHAKES_AT_ONCE).collect().await
}

/// Handshakes that a fill has open at once. The listener turns a connection
/// away whose handshake it couldn't start within three seconds, and a slow
/// computer has no time for all of them together.
const HANDSHAKES_AT_ONCE: usize = 8;

/// Take every listener permit with a handshaken connection that sends nothing.
async fn fill(fixture: &Fixture) -> TestResult<Vec<TlsStream<TcpStream>>> {
    let silent = stream::iter(0..DEFAULT_MAX_CONCURRENT_HANDSHAKES)
        .map(|_| fixture.handshake())
        .buffer_unordered(HANDSHAKES_AT_ONCE)
        .try_collect();
    Ok(silent.await?)
}

/// What `observe` finds within `bound` from now. `None` if the computer took
/// longer: then silent connections may have been closed meanwhile, and neither
/// an answer nor a refusal says anything about the permits. Also `None` if the
/// listener was too busy for one of the connections. Neither counts as a pass.
async fn within<T>(bound: Duration, observe: impl Future<Output = TestResult<T>>) -> Option<T> {
    let began = Instant::now();
    match timeout(bound, observe).await {
        Ok(Ok(found)) if began.elapsed() < bound => Some(found),
        Ok(Err(error)) => {
            eprintln!("no result within {bound:?}: {error}");
            None
        }
        _ => {
            eprintln!("no result within {bound:?}: too slow");
            None
        }
    }
}

/// `false` if this computer was too slow for `bound` to show anything.
async fn silent_connections_return_their_permits(
    bound: Duration,
    timeouts: ListenerTimeouts,
) -> TestResult<bool> {
    let fixture = Fixture::start(timeouts).await?;

    // Every permit is held by a connection that has sent no application byte.
    let held = within(bound, async {
        let silent = fill(&fixture).await?;
        Ok((silent, refused_at_capacity(&fixture).await))
    });
    let Some((mut silent, refused)) = held.await else {
        fixture.shutdown().await?;
        return Ok(false);
    };
    let filled_at = Instant::now();
    assert!(
        refused,
        "a further connection was served while every listener permit was held"
    );

    // The bound must close the silent connections and return their permits.
    let closed_by = bound + bound.max(Duration::from_secs(3));
    for stream in &mut silent {
        let read = timeout(closed_by, stream.read(&mut [0_u8; 1]))
            .await
            .map_err(|_| "a silent connection was still open after its bound")?;
        assert_eq!(
            read.unwrap_or(0),
            0,
            "a silent connection returned application bytes instead of being closed"
        );
    }
    let closed_after = filled_at.elapsed();
    assert!(
        closed_after < closed_by,
        "silent connections were closed after {closed_after:?}, beyond the configured bound"
    );

    // The permit count is back to full: every permit is held again at the same
    // time, by a connection that was served.
    let reclaimed = within(bound, async { Ok(refill(&fixture).await) }).await;

    drop(silent);
    fixture.shutdown().await?;
    Ok(reclaimed.is_some())
}

/// Red before the fix: the silent connections never released their permits, so
/// a further connection stayed refused forever.
#[tokio::test]
async fn silent_tls_connections_release_listener_permits_within_the_pre_request_bound() -> TestResult
{
    for bound in SILENT_BOUNDS {
        let timeouts = ListenerTimeouts {
            handshake_timeout: bound.max(Duration::from_secs(5)),
            pre_request_timeout: bound,
            // This one ends a silent connection too, and may not be longer. A
            // shorter one would leave less time than `bound` says.
            http1_header_read_timeout: bound,
        };
        if silent_connections_return_their_permits(bound, timeouts).await? {
            return Ok(());
        }
    }
    Err("the listener did not return every permit, or this computer is too slow to tell".into())
}

/// The pre-request bound must not touch an established connection: an in-flight
/// request that runs five times longer than the bound still completes, and the
/// same connection still serves a second keep-alive request afterwards.
#[tokio::test]
async fn established_request_survives_well_past_the_pre_request_bound() -> TestResult {
    let timeouts = ListenerTimeouts {
        handshake_timeout: Duration::from_secs(5),
        pre_request_timeout: SURVIVAL_PRE_REQUEST,
        http1_header_read_timeout: SURVIVAL_HEADER_READ,
    };
    let fixture = Fixture::start(timeouts).await?;

    let mut stream = fixture.handshake().await?;
    write_request(&mut stream, "/slow", false).await?;
    let started = Instant::now();
    let response = timeout(
        SLOW_REQUEST + Duration::from_secs(5),
        read_response(&mut stream),
    )
    .await
    .map_err(|_| "the in-flight request was cut off by the pre-request bound")??;
    assert!(
        response.contains("200 OK") && response.contains(SLOW_BODY),
        "the in-flight request did not complete: {response}"
    );
    assert!(
        started.elapsed() >= SLOW_REQUEST,
        "the fixture request returned before its own duration elapsed"
    );
    assert!(
        started.elapsed() > SURVIVAL_PRE_REQUEST * 4,
        "the in-flight request did not outlive the pre-request bound by a wide margin"
    );

    // The deadline is disarmed for good, so the same connection still serves a
    // second request long after the pre-request bound elapsed.
    write_request(&mut stream, "/quick", true).await?;
    let response = timeout(Duration::from_secs(5), read_response(&mut stream))
        .await
        .map_err(|_| "the keep-alive connection was closed after its first request")??;
    assert!(
        response.contains("200 OK") && response.contains(QUICK_BODY),
        "the keep-alive connection did not serve a second request: {response}"
    );

    drop(stream);
    fixture.shutdown().await
}

/// An HTTP/1 connection that has already dispatched a request and then goes
/// idle is bounded by the header-read deadline rather than the pre-request
/// deadline, so it also cannot hold a permit indefinitely.
#[tokio::test]
async fn idle_keep_alive_connection_is_closed_by_the_header_read_bound() -> TestResult {
    let timeouts = ListenerTimeouts {
        handshake_timeout: Duration::from_secs(5),
        pre_request_timeout: SURVIVAL_PRE_REQUEST,
        http1_header_read_timeout: SURVIVAL_HEADER_READ,
    };
    let fixture = Fixture::start(timeouts).await?;

    let mut stream = fixture.handshake().await?;
    write_request(&mut stream, "/quick", false).await?;
    let response = timeout(Duration::from_secs(5), read_response(&mut stream))
        .await
        .map_err(|_| "the first keep-alive request did not complete")??;
    assert!(
        response.contains(QUICK_BODY),
        "the first keep-alive request did not complete: {response}"
    );

    let read = timeout(
        SURVIVAL_HEADER_READ + Duration::from_secs(3),
        stream.read(&mut [0_u8; 1]),
    )
    .await
    .map_err(|_| "an idle keep-alive connection was never closed")?;
    assert_eq!(
        read.unwrap_or(0),
        0,
        "an idle keep-alive connection returned application bytes instead of being closed"
    );

    drop(stream);
    fixture.shutdown().await
}

/// E1-33: a stop-accepting request closes the listening socket at once and
/// leaves every accepted connection served until the listener itself is
/// cancelled.  A relay uses it at the start of a graceful stop, so no new
/// device or consumer connection is admitted while the actor still drains.
///
/// Red without the stop-accepting branch in the accept loop: the connection
/// attempted after the request is accepted and answered.
#[tokio::test]
async fn stop_accepting_refuses_new_connections_and_keeps_serving_accepted_ones() -> TestResult {
    let stop_accepting = CancellationToken::new();
    let fixture = Fixture::start_with(
        ListenerTimeouts::default(),
        tunnel_transport::AcceptedSocketOptions {
            stop_accepting: Some(stop_accepting.clone()),
            ..Default::default()
        },
    )
    .await?;

    // Control: the listener accepts and serves before the request.
    let mut control = fixture.handshake().await?;
    write_request(&mut control, "/quick", true).await?;
    assert!(read_response(&mut control).await?.contains(QUICK_BODY));

    // One request is in flight across the stop, one connection is idle.
    let mut in_flight = fixture.handshake().await?;
    write_request(&mut in_flight, "/slow", false).await?;
    let mut idle = fixture.handshake().await?;
    write_request(&mut idle, "/quick", false).await?;
    assert!(read_response(&mut idle).await?.contains(QUICK_BODY));

    stop_accepting.cancel();
    let stopped_at = Instant::now();
    // The listening socket is closed: the operating system refuses.
    // (A connection that reached the listen backlog as the socket closed is
    // reset; from then on every attempt is refused.)
    loop {
        match TcpStream::connect(fixture.address).await {
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => break,
            _ if stopped_at.elapsed() < Duration::from_secs(1) => {
                sleep(Duration::from_millis(5)).await;
            }
            _ => return Err("the listening socket was open 1 s after stop-accepting".into()),
        }
    }
    assert!(
        !fixture.server.is_finished(),
        "the listener ended on stop-accepting instead of serving on"
    );

    // Accepted connections are still served: the in-flight request finishes
    // and the idle keep-alive connection takes a new request.
    assert!(read_response(&mut in_flight).await?.contains(SLOW_BODY));
    write_request(&mut idle, "/quick", true).await?;
    assert!(read_response(&mut idle).await?.contains(QUICK_BODY));
    assert!(!fixture.server.is_finished());

    fixture.shutdown().await
}
