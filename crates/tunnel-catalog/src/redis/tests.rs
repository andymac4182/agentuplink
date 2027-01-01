use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

/// Catalog connection profiles select native plaintext and verified TLS
/// connectors before any socket is opened.
#[test]
fn catalog_builds_plaintext_and_tls_native_connectors() {
    super::build_catalog_connectors("redis://127.0.0.1:6379/", None)
        .expect("plaintext catalog connector");
    super::build_catalog_connectors(
        "rediss://localhost:6379/",
        Some(super::RedisTlsOptions::default()),
    )
    .expect("TLS catalog connector");
}

#[test]
fn catalog_handles_do_not_embed_connector_or_lane_state() {
    // One shared resource pointer, three handle-local string pointers,
    // a limit, and flags. The Cluster key prefix stays local to the handle.
    assert!(std::mem::size_of::<RedisCatalog>() <= 9 * std::mem::size_of::<usize>());
}

#[test]
fn cached_read_scripts_keep_fixed_hashes_and_have_no_mutating_calls() {
    let scripts = [
        (
            &*super::RESOLVE_CONSUMER_SCRIPT,
            super::SCRIPT_RESOLVE_CONSUMER,
        ),
        (&*super::RESOLVE_DEVICE_SCRIPT, super::SCRIPT_RESOLVE_DEVICE),
        (
            &*super::standings::SCRIPT,
            super::standings::SOURCE.as_str(),
        ),
        (&*super::AUTHORIZE_SCRIPT, super::SCRIPT_AUTHORIZE),
        (
            &*super::DEVICE_CHALLENGE_SCRIPT,
            super::DEVICE_CHALLENGE_SOURCE.as_str(),
        ),
        (
            &*super::VISIBLE_GRANT_SCRIPT,
            super::VISIBLE_GRANT_SOURCE.as_str(),
        ),
        (
            &*super::AUTHORIZED_OWNER_SCRIPT,
            super::AUTHORIZED_OWNER_SOURCE.as_str(),
        ),
        (
            &*super::service_owners::GROUP_SCRIPT,
            super::service_owners::GROUP_SOURCE.as_str(),
        ),
        (
            &*super::service_owners::DEVICE_SCRIPT,
            super::service_owners::DEVICE_ONCE_SOURCE.as_str(),
        ),
        (&*super::LIST_DEVICES_SCRIPT, super::SCRIPT_LIST_DEVICES),
        (&*super::CURRENT_OWNER_SCRIPT, super::SCRIPT_CURRENT_OWNER),
    ];
    for (cached, source) in scripts {
        assert_eq!(cached.source, source);
        assert_eq!(
            cached.hash(),
            redis_transport::PreparedScript::new(source).hash()
        );
        // These literal calls are audited as reads. A new operation or
        // dynamic invocation needs review before it can use this path.
        for call in source.split("redis.").skip(1) {
            let command = call.strip_prefix("call('").and_then(|s| s.split_once('\''));
            assert!(matches!(
                command,
                Some((
                    "GET" | "HGET" | "HMGET" | "SCARD" | "SMEMBERS" | "SISMEMBER" | "TIME",
                    _
                ))
            ));
        }
    }
}

/// PR #158 review: a failed seed whose rollback stops at the scan bound
/// leaves keys behind, so it must not be reported as "nothing was
/// written".  Driven through the real script with a small bound: five
/// plain writes, then a command Redis refuses.  With a bound of 3 the
/// rollback deletes three keys and stops; with the real bound it deletes
/// all five.  Needs `TUNNEL_CATALOG_REDIS_URL`.
#[tokio::test]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn seed_rollback_that_stops_at_the_scan_bound_is_not_reported_as_nothing_written() {
    let url = std::env::var("TUNNEL_CATALOG_REDIS_URL").expect("TUNNEL_CATALOG_REDIS_URL");
    let mut connection = super::recovery::open_test_connection(&url)
        .await
        .expect("connect");
    for (bound, expected_reply, expected_left) in
        [("3", "rollback_bound", 2_usize), ("100000", "error", 0)]
    {
        let prefix = format!(
            "tunnel-catalog:m6ops-rollback-{}:",
            uuid::Uuid::new_v4().simple()
        );
        let keys: Vec<String> = [
            "meta:fixture_seeded",
            "meta:active_incarnation",
            "meta:redis_run_id",
            "meta:continuity",
            "meta:catalog_generation",
        ]
        .iter()
        .map(|name| format!("{prefix}{name}"))
        .collect();
        let mut ops = super::SeedOperations::default();
        for index in 0..5 {
            ops.command(&["SET", &format!("{prefix}written:{index}"), "1"]);
        }
        ops.command(&["NO-SUCH-COMMAND"]);
        let mut args = vec![prefix.clone(), bound.to_owned()];
        args.extend(ops.0);
        let reply: Vec<String> = super::recovery::query_command(
            &mut connection,
            super::eval_command(&super::seed_script(), &keys, &args),
        )
        .await
        .expect("seed script reply");
        assert_eq!(reply, [expected_reply], "bound {bound}");
        let mut keys = super::command::command("KEYS");
        keys.arg(format!("{prefix}*"));
        let left: Vec<String> = super::recovery::query_command(&mut connection, keys)
            .await
            .expect("KEYS");
        assert_eq!(left.len(), expected_left, "bound {bound}: {left:?}");
        assert!(
            !left.iter().any(|key| key.ends_with("meta:fixture_seeded")),
            "the reservation must never be set after a failed seed"
        );
        match super::seed_reply(&reply) {
            Err(crate::CatalogError::Conflict(message)) if expected_left > 0 => {
                assert!(
                    !message.contains("nothing was written"),
                    "keys remain, yet the error says nothing was written: {message}"
                );
                assert_eq!(message, super::SEED_ROLLBACK_INCOMPLETE);
            }
            Err(crate::CatalogError::Conflict(message)) => {
                assert_eq!(message, super::SEED_WRITE_ROLLED_BACK);
            }
            other => panic!("bound {bound}: unexpected mapping {other:?}"),
        }
        if !left.is_empty() {
            let mut delete = super::command::command("DEL");
            delete.arg(&left);
            super::recovery::query_command::<()>(&mut connection, delete)
                .await
                .expect("DEL");
        }
    }
}

/// Every rollback reply that can leave keys maps to the incomplete
/// message, never to "nothing was written".
#[test]
fn seed_rollback_replies_map_to_distinct_messages() {
    for status in ["rollback_bound", "rollback_failed"] {
        match super::seed_reply(&[status.to_owned()]) {
            Err(crate::CatalogError::Conflict(message)) => {
                assert_eq!(message, super::SEED_ROLLBACK_INCOMPLETE, "{status}");
                assert!(!message.contains("nothing was written"), "{status}");
            }
            other => panic!("{status}: {other:?}"),
        }
    }
    match super::seed_reply(&["error".to_owned()]) {
        Err(crate::CatalogError::Conflict(message)) => {
            assert_eq!(message, super::SEED_WRITE_ROLLED_BACK);
        }
        other => panic!("error: {other:?}"),
    }
}

/// `examples/m1-relay.toml` shipped `agent-tunnel/m1`, which this rule
/// refuses: the documented `serve --config` therefore failed at startup.
/// The rule is the authority for every relay key prefix, so pin both the
/// accepted charset and the exact characters that broke the example.
#[test]
fn redis_namespace_rule_accepts_only_bounded_unambiguous_key_prefixes() {
    for accepted in [
        "agent-tunnel-m1",
        "agent_tunnel.m1",
        "AgentTunnel0",
        "a",
        "-",
        ".",
        "_",
        &"n".repeat(super::MAX_REDIS_NAMESPACE_BYTES),
    ] {
        super::validate_redis_namespace(accepted)
            .unwrap_or_else(|error| panic!("{accepted:?} must be accepted: {error}"));
    }

    for rejected in [
        // The exact namespace the checked-in example shipped.
        "agent-tunnel/m1",
        "",
        &"n".repeat(super::MAX_REDIS_NAMESPACE_BYTES + 1),
        // A second key separator would let a namespace address another
        // namespace's keys.
        "agent:tunnel",
        // Glob metacharacters would change which keys a scan pattern
        // matches.
        "agent*tunnel",
        "agent?tunnel",
        "agent[tunnel]",
        // Whitespace, control bytes and non-ASCII are never key-safe.
        " agent-tunnel",
        "agent-tunnel ",
        "agent\ttunnel",
        "agent\ntunnel",
        "agent\0tunnel",
        "agent-tünnel",
        "agent+tunnel",
        "agent{tunnel}",
    ] {
        assert!(
            super::validate_redis_namespace(rejected).is_err(),
            "{rejected:?} must be rejected"
        );
    }
}

#[test]
fn redis_partition_prefix_is_exactly_one_namespace_hash_tag() {
    let namespace = "shared.catalog_1";
    let prefix = super::redis_partition_prefix(namespace).expect("valid partition namespace");
    assert_eq!(prefix, "tunnel-catalog:{shared.catalog_1}:");

    for suffix in [
        "tenant:00000000-0000-0000-0000-000000000001",
        "idx:tenants",
        "meta:active_incarnation",
        "coord:owner:incarnation:tenant:device",
    ] {
        let key = format!("{prefix}{suffix}");
        let tag = key
            .split_once('{')
            .and_then(|(_, tagged)| tagged.split_once('}'))
            .map(|(tag, _)| tag);
        assert_eq!(
            tag,
            Some(namespace),
            "key must hash on the namespace: {key}"
        );
    }

    assert!(super::redis_partition_prefix("contains{brace").is_err());
}

#[tokio::test]
async fn redis_partition_connectors_require_verified_tls_before_dialing() {
    let first_activation = RedisCatalog::connect_partition_for_first_activation(
        "redis://127.0.0.1:1/0",
        "partition-test",
        "incarnation-test",
        RedisTlsOptions::default(),
    )
    .await
    .expect_err("partition construction must refuse plaintext before dialing");
    assert!(matches!(
        first_activation,
        super::CatalogError::InvalidInput("Redis TLS connection requires a verified rediss:// URL")
    ));

    let reconnect = RedisCatalog::reconnect_partition(
        "redis://127.0.0.1:1/0",
        "partition-test",
        "incarnation-test",
        RedisTlsOptions::default(),
    )
    .await
    .expect_err("partition reconnect must refuse plaintext before dialing");
    assert!(matches!(
        reconnect,
        super::CatalogError::InvalidInput("Redis TLS connection requires a verified rediss:// URL")
    ));
}

/// The namespace is refused before the catalog opens a socket, so a
/// configuration validator mirroring the rule loses no fidelity.
#[tokio::test]
async fn redis_namespace_is_rejected_before_any_connection_attempt() {
    // Port 1 on loopback: a connection attempt fails with a distinct
    // database error, so the namespace error cannot come from the network.
    let namespace_error = super::RedisCatalog::connect("redis://127.0.0.1:1/0", "bad/namespace")
        .await
        .expect_err("an invalid namespace must be refused");
    assert!(
        matches!(
            namespace_error,
            crate::CatalogError::InvalidInput("Redis namespace")
        ),
        "expected the namespace rule, observed {namespace_error:?}"
    );
    let connection_error = super::RedisCatalog::connect("redis://127.0.0.1:1/0", "good-namespace")
        .await
        .expect_err("an unreachable authority must fail");
    assert!(
        !matches!(
            connection_error,
            crate::CatalogError::InvalidInput("Redis namespace")
        ),
        "a valid namespace must reach the connection attempt"
    );
}

#[test]
fn malformed_list_counts_are_rejected_before_allocation() {
    let huge = usize::MAX.to_string();
    assert!(super::parse_device_summaries(&["ok".into(), huge.clone()]).is_err());
    let id = uuid::Uuid::nil().to_string();
    let reply = vec![
        "ok".into(),
        "1".into(),
        id.clone(),
        id.clone(),
        id,
        "fixture".into(),
        "1".into(),
        "".into(),
        "1".into(),
        huge,
    ];
    assert!(super::parse_device_summaries(&reply).is_err());
}

use super::{
    CatalogConnectionStage, RedisCatalog, RedisTlsOptions, is_fixture_namespace, key_component,
};
use uuid::Uuid;

#[test]
fn encoded_key_components_cannot_collide_with_escape_sequences() {
    assert_ne!(key_component("a:b"), key_component("a_3ab"));
    assert_ne!(key_component("_"), key_component("_5f"));
}

#[test]
fn tenant_and_principal_components_remain_independent() {
    let tenant_a = Uuid::from_u128(1);
    let tenant_b = Uuid::from_u128(2);
    let principal_a = Uuid::from_u128(3);
    let principal_b = Uuid::from_u128(4);
    let prefix = "tunnel-catalog:test:";
    let grant_a = format!("{prefix}grant:{tenant_a}:{principal_a}");
    let grant_b = format!("{prefix}grant:{tenant_b}:{principal_a}");
    let grant_c = format!("{prefix}grant:{tenant_a}:{principal_b}");
    assert_ne!(grant_a, grant_b);
    assert_ne!(grant_a, grant_c);
}

#[test]
fn fixture_namespace_guard_is_explicit() {
    assert!(is_fixture_namespace("test-fixture-123"));
    assert!(is_fixture_namespace("m1-fixture-123"));
    assert!(is_fixture_namespace("fixture-123"));
    assert!(!is_fixture_namespace("production-123"));
    assert!(!is_fixture_namespace("test123"));
}

#[tokio::test]
async fn tls_connection_rejects_insecure_profile_and_unbounded_material() {
    let insecure = RedisCatalog::connect_with_tls(
        "rediss://localhost:1/#insecure",
        "test-tls-validation",
        RedisTlsOptions::default(),
    )
    .await
    .expect_err("insecure Redis TLS profile must be rejected before dialing");
    assert!(matches!(
        insecure,
        super::CatalogError::InvalidInput("Redis TLS connection requires a verified rediss:// URL")
    ));

    let empty = RedisCatalog::connect_with_tls(
        "rediss://localhost:1/0",
        "test-tls-validation",
        RedisTlsOptions::with_root_cert_pem(Vec::new()),
    )
    .await
    .expect_err("empty Redis TLS material must be rejected before dialing");
    assert!(matches!(
        empty,
        super::CatalogError::InvalidInput(
            "Redis TLS root certificate PEM must be 1..=1048576 bytes"
        )
    ));

    let oversized = RedisCatalog::connect_with_tls(
        "rediss://localhost:1/0",
        "test-tls-validation",
        RedisTlsOptions::with_root_cert_pem(vec![b'x'; super::MAX_REDIS_TLS_PEM_BYTES + 1]),
    )
    .await
    .expect_err("oversized Redis TLS material must be rejected before dialing");
    assert!(matches!(
        oversized,
        super::CatalogError::InvalidInput(
            "Redis TLS root certificate PEM must be 1..=1048576 bytes"
        )
    ));
}

#[tokio::test]
async fn staged_tls_connection_reports_tls_setup_without_changing_error() {
    let error = RedisCatalog::connect_with_tls_and_deployment_incarnation_staged(
        "rediss://localhost:1/0",
        "test-tls-validation",
        "test-incarnation",
        RedisTlsOptions::with_root_cert_pem(Vec::new()),
    )
    .await
    .expect_err("empty Redis TLS material must be rejected before dialing");
    assert_eq!(error.stage(), CatalogConnectionStage::TlsSetup);
    assert!(matches!(
        error.into_catalog_error(),
        super::CatalogError::InvalidInput(
            "Redis TLS root certificate PEM must be 1..=1048576 bytes"
        )
    ));
}

#[tokio::test]
async fn staged_connection_reports_authority_profile_before_dialing() {
    let error = RedisCatalog::connect_with_deployment_incarnation_staged(
        "redis://localhost:1/0",
        "invalid namespace",
        "test-incarnation",
    )
    .await
    .expect_err("invalid Redis namespace must be rejected before dialing");
    assert_eq!(error.stage(), CatalogConnectionStage::AuthorityProfile);
    assert!(matches!(
        error.into_catalog_error(),
        super::CatalogError::InvalidInput("Redis namespace")
    ));
}

#[derive(Clone, Copy, Debug)]
enum TransportFault {
    InfoWrite,
    InfoRead,
}

#[derive(Default)]
struct TransportObservation {
    writes_completed: AtomicUsize,
    write_bytes: AtomicUsize,
    write_errors: AtomicUsize,
    read_bytes: AtomicUsize,
    read_eof: AtomicUsize,
    read_errors: AtomicUsize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ObservationSnapshot {
    writes_completed: usize,
    write_bytes: usize,
    write_errors: usize,
    read_bytes: usize,
    read_eof: usize,
    read_errors: usize,
}

impl TransportObservation {
    fn snapshot(&self) -> ObservationSnapshot {
        ObservationSnapshot {
            writes_completed: self.writes_completed.load(Ordering::Acquire),
            write_bytes: self.write_bytes.load(Ordering::Acquire),
            write_errors: self.write_errors.load(Ordering::Acquire),
            read_bytes: self.read_bytes.load(Ordering::Acquire),
            read_eof: self.read_eof.load(Ordering::Acquire),
            read_errors: self.read_errors.load(Ordering::Acquire),
        }
    }
}

struct ObservedStream {
    inner: tokio::io::DuplexStream,
    observation: Arc<TransportObservation>,
    fault: TransportFault,
}

struct ObservedDial {
    observation: Arc<TransportObservation>,
    fault: TransportFault,
}

impl redis_transport::Dial for ObservedDial {
    type Stream = ObservedStream;

    async fn dial(
        &self,
        _deadline: tokio::time::Instant,
    ) -> Result<Self::Stream, redis_transport::Error> {
        let (client_stream, server_stream) = tokio::io::duplex(16 * 1024);
        tokio::spawn(serve_observed_redis(server_stream, self.fault));
        Ok(ObservedStream {
            inner: client_stream,
            observation: Arc::clone(&self.observation),
            fault: self.fault,
        })
    }
}

impl AsyncRead for ObservedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buffer) {
            Poll::Ready(Ok(())) => {
                let bytes = buffer.filled().len().saturating_sub(before);
                if bytes == 0 {
                    self.observation.read_eof.fetch_add(1, Ordering::Release);
                } else {
                    self.observation
                        .read_bytes
                        .fetch_add(bytes, Ordering::Release);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => {
                self.observation.read_errors.fetch_add(1, Ordering::Release);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for ObservedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if matches!(self.fault, TransportFault::InfoWrite)
            && bytes
                .windows(b"$4\r\nINFO\r\n".len())
                .any(|window| window == b"$4\r\nINFO\r\n")
        {
            self.observation
                .write_errors
                .fetch_add(1, Ordering::Release);
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "injected INFO write failure",
            )));
        }
        match Pin::new(&mut self.inner).poll_write(cx, bytes) {
            Poll::Ready(Ok(written)) => {
                self.observation
                    .writes_completed
                    .fetch_add(1, Ordering::Release);
                self.observation
                    .write_bytes
                    .fetch_add(written, Ordering::Release);
                Poll::Ready(Ok(written))
            }
            Poll::Ready(Err(error)) => {
                self.observation
                    .write_errors
                    .fetch_add(1, Ordering::Release);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(())),
            Poll::Ready(Err(error)) => {
                self.observation
                    .write_errors
                    .fetch_add(1, Ordering::Release);
                Poll::Ready(Err(error))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn serve_observed_redis(
    mut stream: tokio::io::DuplexStream,
    fault: TransportFault,
) -> io::Result<()> {
    let mut pending = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        pending.extend_from_slice(&buffer[..read]);
        if pending.len() > 16 * 1024 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "bounded Redis observer request buffer exceeded",
            ));
        }
        while let Some((command, consumed)) = mesh_test_support::resp::parse_command(&pending) {
            pending.drain(..consumed);
            match command.name.as_str() {
                "PING" => stream.write_all(b"+PONG\r\n").await?,
                "INFO" => {
                    if matches!(fault, TransportFault::InfoRead) {
                        return Ok(());
                    }
                    let body = b"# Server\r\nrun_id: transport-observer\r\n\r\n";
                    let header = format!("${}\r\n", body.len());
                    stream.write_all(header.as_bytes()).await?;
                    stream.write_all(body).await?;
                    stream.write_all(b"\r\n").await?;
                    return Ok(());
                }
                _ => stream.write_all(b"+OK\r\n").await?,
            }
        }
    }
}

async fn run_observed_transport(
    fault: TransportFault,
) -> (super::CatalogConnectionError, ObservationSnapshot) {
    const OBSERVER_DEADLINE: Duration = Duration::from_secs(3);
    let observation = Arc::new(TransportObservation::default());
    let connector = super::connector::Connector::over(ObservedDial {
        observation: Arc::clone(&observation),
        fault,
    });
    let result = tokio::time::timeout(OBSERVER_DEADLINE, connector.open()).await;
    let error = match result {
        Ok(Err(error)) => error,
        Ok(Ok((_connection, _redis_run_id))) => {
            panic!("injected transport fault unexpectedly passed PING/INFO verification")
        }
        Err(_) => panic!("observed Redis transport probe timed out"),
    };
    (error, observation.snapshot())
}

/// A dial that waits before yielding a test stream, standing in for a cold
/// name lookup before TCP connect.
struct DelayedDial {
    delay: Duration,
}

impl redis_transport::Dial for DelayedDial {
    type Stream = tokio::io::DuplexStream;

    async fn dial(
        &self,
        deadline: tokio::time::Instant,
    ) -> Result<Self::Stream, redis_transport::Error> {
        tokio::time::timeout_at(deadline, tokio::time::sleep(self.delay))
            .await
            .map_err(|_| redis_transport::Error::refused("test dial deadline"))?;
        let (client, server) = tokio::io::duplex(16 * 1024);
        tokio::spawn(serve_setup_peer(server));
        Ok(client)
    }
}

async fn serve_setup_peer(mut stream: tokio::io::DuplexStream) -> io::Result<()> {
    let mut pending = Vec::new();
    let mut buffer = [0_u8; 1024];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        pending.extend_from_slice(&buffer[..read]);
        while let Some((command, consumed)) = mesh_test_support::resp::parse_command(&pending) {
            pending.drain(..consumed);
            match command.name.as_str() {
                "PING" => stream.write_all(b"+PONG\r\n").await?,
                "INFO" => {
                    let body = b"# Server\r\nrun_id: delayed-dial\r\n\r\n";
                    let header = format!("${}\r\n", body.len());
                    stream.write_all(header.as_bytes()).await?;
                    stream.write_all(body).await?;
                    stream.write_all(b"\r\n").await?;
                    return Ok(());
                }
                _ => stream.write_all(b"+OK\r\n").await?,
            }
        }
    }
}

const COLD_DNS: Duration = Duration::from_millis(2_000);

fn delayed_factory(
    delay: Duration,
    budget: Duration,
    step: Duration,
) -> redis_transport::Factory<super::connector::RunId, DelayedDial> {
    redis_transport::Factory::new(
        DelayedDial { delay },
        redis_transport::Login::default(),
        super::connector::RunId,
        redis_transport::ConnectConfig {
            budget,
            step,
            ..redis_transport::ConnectConfig::default()
        },
    )
}

/// M6-C73: a cold two-second resolution fits the native connector budget.
#[tokio::test]
async fn m6c73_cold_dns_lookup_connects_within_the_catalog_budget() {
    let factory = delayed_factory(
        COLD_DNS,
        super::REDIS_CONNECT_TIMEOUT,
        super::REDIS_OPERATION_TIMEOUT,
    );
    let started = std::time::Instant::now();
    let connected = factory
        .connect(tokio::time::Instant::now() + super::REDIS_CONNECT_TIMEOUT)
        .await;
    let elapsed = started.elapsed();
    assert!(
        connected.is_ok(),
        "connect after a cold lookup: {:?}",
        connected.err().map(|error| error.stage())
    );
    assert!(
        elapsed >= COLD_DNS,
        "the resolver delay applied: {elapsed:?}"
    );
}

/// The native factory's explicit deadline owns a slow lookup without a
/// second library default shrinking the configured connect budget.
#[tokio::test]
async fn native_factory_applies_its_configured_connect_budget() {
    const BUDGET: Duration = Duration::from_millis(250);
    let factory = delayed_factory(COLD_DNS, BUDGET, Duration::from_millis(100));
    let started = std::time::Instant::now();
    let result = factory
        .connect(tokio::time::Instant::now() + Duration::from_secs(2))
        .await;
    let elapsed = started.elapsed();
    assert!(result.is_err(), "the dial exceeded the native budget");
    assert!(
        elapsed >= BUDGET - Duration::from_millis(50) && elapsed < Duration::from_millis(1_000),
        "the configured {BUDGET:?} decided: {elapsed:?}"
    );
}

/// M6-C74 review: an unresolved native endpoint is classified `dns`, not
/// `config`, and does not include host text in its error.
#[tokio::test]
async fn unresolvable_host_is_classified_dns() {
    let connector =
        super::connector::Connector::transport("redis://m6c74-no-such-host.invalid:6379/", None)
            .expect("valid native endpoint configuration");
    let error = connector
        .open()
        .await
        .err()
        .expect("an .invalid host never resolves");
    assert_eq!(
        error.stage(),
        CatalogConnectionStage::ConnectionEstablishment
    );
    assert_eq!(error.failure(), crate::CatalogConnectionFailure::Dns);
}

#[tokio::test]
async fn transport_observer_distinguishes_info_write_error_from_peer_read_close() {
    let (write_error, write_observation) = run_observed_transport(TransportFault::InfoWrite).await;
    assert_eq!(write_error.stage(), CatalogConnectionStage::PrimaryIdentity);
    assert!(write_observation.writes_completed >= 1);
    assert!(write_observation.write_bytes > 0);
    assert!(write_observation.read_bytes > 0);
    assert!(write_observation.write_errors >= 1);
    assert_eq!(write_observation.read_errors, 0);

    let (read_error, read_observation) = run_observed_transport(TransportFault::InfoRead).await;
    assert_eq!(read_error.stage(), CatalogConnectionStage::PrimaryIdentity);
    assert!(read_observation.writes_completed >= 2);
    assert!(read_observation.write_bytes > 0);
    assert!(read_observation.read_bytes > 0);
    assert_eq!(read_observation.write_errors, 0);
    assert!(read_observation.read_eof >= 1 || read_observation.read_errors >= 1);
}
