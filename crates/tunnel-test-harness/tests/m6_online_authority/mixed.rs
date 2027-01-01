//! M6-C980: a group of three real relays in the middle of an update. The
//! device's control connection and its data connections reach different
//! relays, one of them of an older release (`TUNNEL_OLDER_RELAY_BIN`), and its
//! data connection is replaced twice.

use super::*;
use redis_transport::Request;
use std::sync::atomic::{AtomicUsize, Ordering};
use tunnel_test_harness::redis_fixture;

/// Where the first connection goes, and every later one.
struct Steered {
    address: SocketAddr,
    later: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl Steered {
    async fn start(first: SocketAddr, later: SocketAddr) -> GateResult<Self> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|_| "steering listener")?;
        let address = listener.local_addr().map_err(|_| "steering address")?;
        let count = Arc::new(AtomicUsize::new(0));
        let counted = count.clone();
        let task = tokio::spawn(async move {
            let mut target = first;
            while let Ok((mut device, _)) = listener.accept().await {
                let to = std::mem::replace(&mut target, later);
                if to == later {
                    counted.fetch_add(1, Ordering::AcqRel);
                }
                tokio::spawn(async move {
                    if let Ok(mut relay) = tokio::net::TcpStream::connect(to).await {
                        let _ = tokio::io::copy_bidirectional(&mut device, &mut relay).await;
                    }
                });
            }
        });
        Ok(Self {
            address,
            later: count,
            task,
        })
    }
}

/// `start_relays`, with a program for each relay and quick rotations.
async fn start_group(fixture: &mut Fixture, programs: [&Path; 3]) -> GateResult {
    for (relay, program) in fixture.relays.iter_mut().zip(programs) {
        let mut config = fs::read_to_string(&relay.config).map_err(|_| "read relay config")?;
        config.push_str("\n[rotation]\ninterval_seconds = 6\nhandshake_timeout_seconds = 2\noverlap_seconds = 5\n");
        fs::write(&relay.config, config).map_err(|_| "write relay config")?;
        let path = relay.config.display().to_string();
        let arguments = ["initialize".into(), "--config".into(), path.clone()];
        command(program, &arguments).await?;
        let specification = common::relay_serve_process_spec(program)
            .arg("--config")
            .arg(path);
        drop(relay.reservations.take());
        fixture.relay_processes.push(
            ManagedProcess::spawn("mixed-group-relay", specification)
                .await
                .map_err(|_| "start a relay of the mixed group")?,
        );
    }
    for (relay, process) in fixture.relays.iter().zip(&mut fixture.relay_processes) {
        let authority = &fixture.pki.server_ca.certificate_der;
        wait_for_ready(process, relay.consumer, authority)
            .await
            .map_err(|_| "a relay of the mixed group is not ready")?;
    }
    Ok(())
}

// Generations can be skipped on abort. Count only distinct, installed
// carriers observed under the original owner, session and epoch.
fn observe(
    original: &SessionEvidence,
    current: &SessionEvidence,
    active: &mut BTreeMap<u64, String>,
) -> GateResult {
    require(
        current.owner == original.owner
            && current.relay_pids == original.relay_pids
            && current.session.session_id == original.session.session_id
            && current.session.epoch == original.session.epoch,
        "session or owner changed",
    )?;
    let generation = current.session.generation;
    if let Some((&last, id)) = active.last_key_value() {
        if generation == last {
            return require(
                id == &current.connection_id,
                "connection changed within a generation",
            );
        }
        require(
            generation > last && !active.values().any(|id| id == &current.connection_id),
            "carrier reused",
        )?;
    }
    active.insert(generation, current.connection_id.clone());
    Ok(())
}

/// The relay at 1 owns the device; its data connections enter at `entrance`.
async fn update(
    fixture: &mut Fixture,
    catalog: &RedisCatalog,
    programs: [&Path; 3],
    entrance: usize,
) -> GateResult {
    fixture.start_authority().await?;
    let client = fixture.client(&fixture.relays[0].identity)?;
    fixture.wait_checkpoint(&client).await?;
    start_group(fixture, programs).await?;
    let steered = Steered::start(fixture.relays[1].device, fixture.relays[entrance].device).await?;
    fixture.client_config.relay_url = format!(
        "wss://localhost:{}/v1/tunnel/control",
        steered.address.port()
    );
    fixture.connect_device().await?;
    fixture.canary("joined").await?;
    let first = fixture.session_evidence(catalog).await?;
    let mut active = BTreeMap::new();
    observe(&first, &first, &mut active)?;
    let started = Instant::now();
    while active.len() < 3 {
        require(
            started.elapsed() < Duration::from_secs(30),
            "the data connection was not replaced twice",
        )?;
        fixture.canary("between").await?;
        observe(
            &first,
            &fixture.session_evidence(catalog).await?,
            &mut active,
        )?;
        sleep(Duration::from_millis(100)).await;
    }
    fixture.canary("replaced").await?;
    // The same session all along, owned by the relay at 1.
    observe(
        &first,
        &fixture.session_evidence(catalog).await?,
        &mut active,
    )?;
    let entered = steered.later.load(Ordering::Acquire);
    require(entered >= 3, "a data connection took another way")?;
    steered.task.abort();
    Ok(())
}

async fn in_a_mixed_group(old: [bool; 3], entrance: usize, maintenance: bool) {
    let older = PathBuf::from(
        env::var_os("TUNNEL_OLDER_RELAY_BIN").expect("TUNNEL_OLDER_RELAY_BIN is required"),
    );
    let upstream_url = env::var("TEST_REDIS_URL").expect("TEST_REDIS_URL is required");
    let upstream = parse_plaintext_upstream(&upstream_url).expect("disposable loopback Redis");
    let suffix = Uuid::new_v4().simple().to_string();
    let namespace = format!("test-mixed-group-{suffix}");
    let username = format!("mixed-{suffix}");
    let password = Uuid::new_v4().simple().to_string();
    let mut admin = redis_fixture::Client::open(upstream_url.as_str())
        .expect("admin Redis client")
        .connect()
        .await
        .expect("admin Redis connection");
    admin
        .query::<()>(
            Request::new("ACL")
                .arg("SETUSER")
                .arg(&username)
                .args(["reset", "on"])
                .arg(format!(">{password}"))
                .arg(format!("~tunnel-catalog:{namespace}:membership:operator:*"))
                .args([
                    "+ping", "+info", "+eval", "+hget", "+hlen", "+hset", "+expire",
                ]),
        )
        .await
        .expect("publisher user");
    let catalog =
        RedisCatalog::connect_for_recovery(&upstream_url, &namespace, "authority-incarnation-a")
            .await
            .expect("fixture catalog");
    catalog
        .activate_deployment_incarnation()
        .await
        .expect("fixture incarnation");
    let run = catalog.bound_redis_run_id();
    let mut fixture = Fixture::create(upstream, &namespace, &username, &password, run, &catalog)
        .await
        .expect("mixed group");
    if maintenance {
        assert!(!old[1]);
        let path = &fixture.relays[1].config;
        let config = fs::read_to_string(path).expect("owner config");
        fs::write(path, format!("redis_transport = \"maintenance\"\n{config}"))
            .expect("set owner transport");
    }
    let newer = fixture.relay_binary.clone();
    let programs = old.map(|old| if old { &*older } else { &*newer });
    let outcome = timeout(
        Duration::from_secs(90),
        update(&mut fixture, &catalog, programs, entrance),
    )
    .await
    .unwrap_or(Err("the mixed group ran past its bound"));
    let cleanup = fixture.cleanup().await;
    let keys = catalog.cleanup_fixture_namespace().await;
    let user: std::result::Result<i64, redis_transport::Error> = admin
        .query(Request::new("ACL").args(["DELUSER", &username]))
        .await;
    outcome.expect("the mixed group");
    cleanup.expect("end the mixed group");
    keys.expect("remove the namespace");
    user.expect("remove the user");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Redis, the built programs and an older relay"]
async fn data_connections_enter_a_new_owner_through_an_older_relay() {
    in_a_mixed_group([false, false, true], 2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Redis, the built programs and an older relay"]
async fn data_connections_enter_an_older_owner_through_a_new_relay() {
    in_a_mixed_group([false, true, false], 2, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Redis, the built programs and an older relay"]
async fn a_new_owner_with_maintenance_transport_accepts_an_older_ingress() {
    in_a_mixed_group([false, false, true], 2, true).await;
}

#[test]
fn a_skipped_generation_is_not_a_second_replacement() {
    let snapshot = |generation| SessionEvidence {
        owner: OwnerToken {
            deployment_incarnation: "mixed".into(),
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            node_id: "relay-b".into(),
            boot_id: "boot".into(),
            session_id: "session".into(),
            epoch: 7,
        },
        session: SessionInfo {
            session_id: "session".into(),
            epoch: 7,
            generation,
        },
        connection_id: format!("data-{generation}"),
        relay_pids: vec![1, 2, 3],
    };
    let first = snapshot(1);
    let mut active = BTreeMap::new();
    for generation in [1, 3, 3] {
        observe(&first, &snapshot(generation), &mut active).unwrap();
    }
    assert_eq!(active.len(), 2);
    let mut changed = snapshot(4);
    changed.session.epoch += 1;
    assert!(observe(&first, &changed, &mut active).is_err());
    let mut reused = snapshot(4);
    reused.connection_id = first.connection_id.clone();
    assert!(observe(&first, &reused, &mut active).is_err());
    assert_eq!(active.len(), 2);
    observe(&first, &snapshot(4), &mut active).unwrap();
    assert_eq!(active.len(), 3);
}
