//! M6-C950: Redis restarts under a group of three real relays and the real
//! authority. The group stays out until the operator says, once for the relays
//! and once for the authority, that Redis came back in place.
//!
//! Each test owns a `redis-server` of its own on a loopback port, started and
//! ended here: `TUNNEL_REDIS_SERVER_BIN`, or the one on the path.

use super::*;
use restart_checks::{
    DeviceEvidence, Event, FirstEcho, RefusalWatch, SAMPLE_INTERVAL, SplitRounds, observe_pair,
    staged_checkpoint_progress,
};
use restart_device::{DeviceProbe, ready_session, stop_second};
use std::process::{Child, Command, Stdio};

const ALLOW_RESTART: &str = "--allow-group-redis-restart";
const DECLARED: [&str; 2] = ["--redis-restarted-in-place", "--old-redis-unreachable"];
/// The second address of each Redis here, for a relay that takes another way to it.
// macOS does not bind the rest of 127/8 without an interface alias. Its
// IPv6 loopback lets the old Redis keep its own listener without one.
const OTHER_WAY: &str = if cfg!(target_os = "macos") {
    "::1"
} else {
    "127.0.0.2"
};
/// How long a group without the command is watched staying out.
const WATCHED: Duration = Duration::from_secs(20);

struct OwnRedis {
    directory: tempfile::TempDir,
    address: SocketAddr,
    process: Option<Child>,
}

impl OwnRedis {
    fn new(username: &str, password: &str, namespace: &str) -> GateResult<Self> {
        let directory = tempfile::tempdir().map_err(|_| "Redis directory")?;
        let address = free_tcp_addr();
        let path = directory.path().display();
        fs::write(
            directory.path().join("redis.conf"),
            format!(
                "bind 127.0.0.1 {OTHER_WAY}\nport {}\ndir {path}\nsave \"\"\nappendonly yes\nappendfsync always\nno-appendfsync-on-rewrite no\naof-load-truncated no\nmaxmemory-policy noeviction\nuser {username} on >{password} ~tunnel-catalog:{namespace}:membership:operator:* +ping +info +eval +hget +hlen +hset +expire\n",
                address.port()
            ),
        )
        .map_err(|_| "Redis configuration")?;
        Ok(Self {
            directory,
            address,
            process: None,
        })
    }

    fn url(&self) -> String {
        format!("redis://{}/0", self.address)
    }

    fn second_address(&self) -> GateResult<SocketAddr> {
        Ok(SocketAddr::new(
            OTHER_WAY.parse().map_err(|_| "second Redis address")?,
            self.address.port(),
        ))
    }

    async fn start(&mut self) -> GateResult<redis::aio::MultiplexedConnection> {
        let binary = env::var_os("TUNNEL_REDIS_SERVER_BIN").unwrap_or("redis-server".into());
        let child = Command::new(binary)
            .arg(self.directory.path().join("redis.conf"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "start redis-server")?;
        let pid = child.id();
        self.process = Some(child);
        let mut admin = reconnect_admin(&self.url()).await?;
        // Do not seed or reconfigure a different server if the port was
        // occupied between choosing it and starting our child.
        let info: String = redis::cmd("INFO")
            .arg("server")
            .query_async(&mut admin)
            .await
            .map_err(|_| "read Redis process identity")?;
        let expected = format!("process_id:{pid}");
        require(
            info.lines().any(|line| line == expected),
            "Redis process is not the fixture child",
        )?;
        Ok(admin)
    }

    /// Leave this Redis running, reached by its second address only, and give
    /// another one its place: the same address and port, and a copy of its files.
    async fn split(&self) -> GateResult<Self> {
        let mut admin = admin_connection(&format!("redis://{}/0", self.second_address()?)).await?;
        let first = self.address.to_string();
        for words in [
            &["CONFIG", "SET", "bind", OTHER_WAY][..],
            &["CLIENT", "KILL", "LADDR", &first][..],
        ] {
            let mut command = redis::cmd(words[0]);
            command.arg(&words[1..]);
            command
                .exec_async(&mut admin)
                .await
                .map_err(|_| "leave the first address")?;
        }
        let directory = tempfile::tempdir().map_err(|_| "Redis directory")?;
        let configured = fs::read_to_string(self.directory.path().join("redis.conf"))
            .map_err(|_| "read the Redis configuration")?
            .replace(
                &self.directory.path().display().to_string(),
                &directory.path().display().to_string(),
            )
            .replace(&format!(" {OTHER_WAY}"), "");
        fs::write(directory.path().join("redis.conf"), configured)
            .map_err(|_| "Redis configuration")?;
        let copy = Self {
            directory,
            address: self.address,
            process: None,
        };
        Self::copy(&self.data(), &copy.data())?;
        Ok(copy)
    }

    /// As a crash ends it: nothing is saved on the way out.
    fn kill(&mut self) {
        if let Some(mut child) = self.process.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn data(&self) -> PathBuf {
        self.directory.path().join("appendonlydir")
    }

    fn copy(from: &Path, to: &Path) -> GateResult {
        let _ = fs::remove_dir_all(to);
        fs::create_dir(to).map_err(|_| "copy of Redis")?;
        for entry in fs::read_dir(from).map_err(|_| "read Redis files")? {
            let entry = entry.map_err(|_| "read Redis files")?;
            fs::copy(entry.path(), to.join(entry.file_name())).map_err(|_| "copy Redis files")?;
        }
        Ok(())
    }
}

impl Drop for OwnRedis {
    fn drop(&mut self) {
        self.kill();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StartMode {
    Pinned,
    Operator,
    AuthorizationTransport,
}

struct Group {
    fixture: Fixture,
    redis: OwnRedis,
    // The authority and the relays must stop before either side of a
    // split goes away, including when a scenario returns an error.
    split: Option<(OwnRedis, RedisTlsProxy)>,
    catalog: RedisCatalog,
}

/// What a command printed, and whether it succeeded.
fn operate(binary: &Path, arguments: &[&str]) -> GateResult<(bool, String)> {
    let output = Command::new(binary)
        .args(arguments)
        .output()
        .map_err(|_| "run an operator command")?;
    let text = [output.stdout, output.stderr].concat();
    Ok((
        output.status.success(),
        String::from_utf8_lossy(&text).into_owned(),
    ))
}

impl Group {
    async fn start(mode: StartMode) -> GateResult<Self> {
        let layout = StateLayout::select(env::var_os("TUNNEL_RESTART_STATE_LAYOUT").as_deref())?;
        eprintln!("restart_state_layout={layout:?}");
        let suffix = Uuid::new_v4().simple().to_string();
        let namespace = format!("test-group-restart-{suffix}");
        let username = format!("publisher-{suffix}");
        let password = Uuid::new_v4().simple().to_string();
        let mut redis = OwnRedis::new(&username, &password, &namespace)?;
        redis.start().await?;
        let catalog =
            RedisCatalog::connect_for_recovery(&redis.url(), &namespace, "authority-incarnation-a")
                .await
                .map_err(|_| "fixture catalog")?;
        catalog
            .activate_deployment_incarnation()
            .await
            .map_err(|_| "activate the fixture incarnation")?;
        let mut fixture = Fixture::create_with_layout(
            redis.address,
            &namespace,
            &username,
            &password,
            catalog.bound_redis_run_id(),
            &catalog,
            layout,
        )
        .await?;
        if let Err(start) = Self::start_members(&mut fixture, mode).await {
            let cleanup = fixture.cleanup().await;
            eprintln!("restart startup failed: stage={start} cleanup={cleanup:?}");
            return Err(start);
        }
        Ok(Self {
            fixture,
            redis,
            split: None,
            catalog,
        })
    }

    async fn start_members(fixture: &mut Fixture, mode: StartMode) -> GateResult {
        fixture.start_authority().await?;
        let client = fixture.client(&fixture.relays[0].identity)?;
        fixture.wait_checkpoint(&client).await?;
        if mode == StartMode::AuthorizationTransport {
            for relay in &fixture.relays {
                let original = fs::read_to_string(&relay.config).map_err(|_| "relay config")?;
                fs::write(
                    &relay.config,
                    format!("redis_transport = \"authorization\"\n{original}"),
                )
                .map_err(|_| "select authorization transport")?;
            }
        }
        if mode == StartMode::Pinned {
            fixture.start_relays().await?;
        } else {
            fixture.start_relays_with(&[ALLOW_RESTART]).await?;
        }
        if mode == StartMode::AuthorizationTransport {
            for relay in &fixture.relay_processes {
                require(
                    String::from_utf8_lossy(&relay.stderr())
                        .contains("Redis transport in use: authorization"),
                    "a relay did not start on the requested transport",
                )?;
            }
        }
        fixture.connect_device().await?;
        fixture.canary("before-the-restart").await
    }

    fn config(&self) -> String {
        self.fixture.relays[0].config.display().to_string()
    }

    /// `rebind-redis-run` with these declarations.
    fn rebind(&self, declared: &[&str]) -> GateResult<(bool, String)> {
        let config = self.config();
        let mut arguments = vec!["rebind-redis-run", "--config", &config];
        arguments.extend(declared);
        operate(&self.fixture.relay_binary, &arguments)
    }

    /// `approve-redis-restart` with these declarations.
    fn approve(&self, next: &str, declared: &[&str]) -> GateResult<(bool, String)> {
        let config = self.fixture.config.display().to_string();
        let mut arguments = vec![
            "approve-redis-restart",
            "--config",
            &config,
            "--previous-redis-run-id",
            &self.fixture.redis_run,
            "--expected-redis-run-id",
            next,
        ];
        arguments.extend(declared);
        operate(&self.fixture.authority_binary, &arguments)
    }

    /// The authority ends by itself once it sees another run.
    async fn authority_ends(&mut self) -> GateResult {
        let process = self.fixture.authority.take().ok_or("authority missing")?;
        let exit = authority_exit::finish(process, authority_exit::Expected::ChangedRun).await;
        // A state failure is not an expected refusal. Still inspect the
        // independent approval even if the authority died prematurely.
        require(
            self.fixture.state()?["expected_redis_run_id"].as_str()
                == Some(self.fixture.redis_run.as_str()),
            "authority approval moved without an operator command",
        )?;
        exit
    }

    /// The two commands and the authority's start, as an operator gives them.
    async fn bring_back(&mut self, admin: &mut redis::aio::MultiplexedConnection) -> GateResult {
        let next = redis_run(admin).await?;
        let (done, said) = self.rebind(&DECLARED)?;
        require(
            done && said.contains(&next) && said.contains(&self.fixture.redis_run),
            "rebind-redis-run did not name both runs",
        )?;
        let (done, _) = self.approve(&next, &DECLARED)?;
        require(done, "approve-redis-restart was refused")?;
        self.fixture.redis_run = next;
        self.fixture.start_authority().await
    }

    /// While the relays own the checkpoint permits, observe only the
    /// independent state file. Approval cleared its previous confirmation.
    async fn wait_for_fresh_publication(&self) -> GateResult<u64> {
        let started = Instant::now();
        timeout(PUBLISH_BOUND, async {
            loop {
                if let Some(confirmed) = self.fixture.publication(None)?.confirmed {
                    require(
                        started.elapsed() < PUBLISH_BOUND,
                        "late authority confirmation",
                    )?;
                    return Ok(confirmed.membership_version);
                }
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| "no fresh authority confirmation on the new run")?
    }

    /// A running listener alone says nothing about whether the authority
    /// published a round eligible to move this exact transition.
    async fn confirmed_but_pending(
        &self,
        admin: &mut redis::aio::MultiplexedConnection,
        previous: &str,
    ) -> GateResult<(String, Option<String>)> {
        let version = self.wait_for_fresh_publication().await?;
        let pending = self.transition(admin).await?;
        let prefix = format!("group:{previous}:{}:", self.fixture.redis_run);
        let floor = pending
            .1
            .as_deref()
            .and_then(|record| record.strip_prefix(&prefix))
            .and_then(|floor| floor.parse::<u64>().ok())
            .ok_or("missing or unexpected pending transition")?;
        require(
            version > floor,
            "authority confirmation did not clear the staged floor",
        )?;
        require(
            pending.0 == previous,
            "a relay committed an ineligible transition",
        )?;
        Ok(pending)
    }

    async fn wait_for_commit(
        &self,
        admin: &mut redis::aio::MultiplexedConnection,
        before: &(String, Option<String>),
    ) -> GateResult {
        let started = Instant::now();
        timeout(PUBLISH_BOUND, async {
            loop {
                let (run, marker) = self.transition(admin).await?;
                require(marker == before.1, "approval replaced a staged transition")?;
                if run == self.fixture.redis_run {
                    return require(started.elapsed() < PUBLISH_BOUND, "late transition commit");
                }
                require(run == before.0, "unexpected intermediate run binding")?;
                sleep(Duration::from_millis(100)).await;
            }
        })
        .await
        .map_err(|_| "upgraded members did not commit the transition")?
    }

    async fn transition(
        &self,
        admin: &mut redis::aio::MultiplexedConnection,
    ) -> GateResult<(String, Option<String>)> {
        let namespace = self.fixture.inventory["redis_namespace"]
            .as_str()
            .ok_or("namespace")?;
        redis::cmd("MGET")
            .arg(format!("tunnel-catalog:{namespace}:meta:redis_run_id"))
            .arg(format!("tunnel-catalog:{namespace}:meta:group_restart"))
            .query_async(admin)
            .await
            .map_err(|_| "read the Redis run and staged transition")
    }

    async fn probe(&self, relay: usize, phase: &'static str) -> GateResult<CanaryReply> {
        self.fixture
            .exchange_at(
                relay,
                phase,
                &self.fixture.consumer_token,
                CanaryReply::parse,
            )
            .await
    }

    /// Redis loss can end the original session before the test requests a
    /// stop. Join it and distinguish the relay's exact close from a failed
    /// shutdown. This exception never applies to a new session under test.
    async fn retire_original_device(&mut self) -> GateResult {
        let Some(handle) = self.fixture.connector.take() else {
            return Ok(());
        };
        let result = timeout(PROCESS_BOUND, handle.stop())
            .await
            .map_err(|_| "pre-restart device stop deadline")?;
        restart_checks::original_device_stopped(result, &handle.readiness().borrow())
    }

    async fn serves_within(
        &mut self,
        phase: &'static str,
        bound: Duration,
    ) -> GateResult<Duration> {
        let started = Instant::now();
        let mut original = true;
        loop {
            if self.probe(0, phase).await?.served()? {
                break;
            }
            if original {
                self.retire_original_device().await?;
                original = false;
            } else {
                self.fixture.stop_device().await?;
            }
            self.fixture.connector = ready_session(self.fixture.client_config.clone()).await?;
            if self.fixture.connector.is_some() && self.probe(0, phase).await?.served()? {
                break;
            }
            require(started.elapsed() < bound, "the group did not serve again")?;
            sleep(Duration::from_millis(200)).await;
        }
        let elapsed = started.elapsed();
        require(elapsed < bound, "group served after the deadline")?;
        Ok(elapsed)
    }

    async fn stays_out(
        &mut self,
        admin: &mut redis::aio::MultiplexedConnection,
        phase: &'static str,
        watched: Duration,
    ) -> GateResult {
        let started = Instant::now();
        let device =
            DeviceProbe::start(&self.fixture, admin, self.fixture.client_config.clone()).await?;
        let mut watch = RefusalWatch::default();
        while started.elapsed() < watched {
            watch.canary(self.probe(0, phase).await?)?;
            self.retire_original_device().await?;
            watch.device(device.check(admin).await?, started.elapsed() < watched)?;
            sleep(Duration::from_millis(500)).await;
        }
        device.finish(admin, phase, watch).await
    }

    async fn all_unready(&self) -> GateResult {
        for relay in &self.fixture.relays {
            let started = Instant::now();
            let (status, _) = common::health_request(
                relay.consumer,
                &self.fixture.pki.server_ca.certificate_der,
                "/readyz",
            )
            .await
            .map_err(|_| "read a relay's readiness")?;
            require(status == 503, "a relay accepted an unapproved or older run")?;
            require(
                started.elapsed() < common::PROBE_TIMEOUT,
                "late readiness refusal",
            )?;
        }
        Ok(())
    }

    async fn all_ready(&mut self) -> GateResult {
        let fixture = &mut self.fixture;
        require(
            fixture.relay_processes.len() == 3,
            "a relay process is missing",
        )?;
        for (relay, process) in fixture.relays.iter().zip(&mut fixture.relay_processes) {
            let started = Instant::now();
            wait_for_ready(
                process,
                relay.consumer,
                &fixture.pki.server_ca.certificate_der,
            )
            .await
            .map_err(|_| "a serving relay did not return to readiness")?;
            require(
                started.elapsed() < common::READY_DEADLINE,
                "late relay readiness",
            )?;
        }
        Ok(())
    }
}

async fn in_a_group<F>(mode: StartMode, scenario: impl FnOnce(Group) -> F + Send + 'static)
where
    F: Future<Output = (Group, GateResult)> + Send + 'static,
{
    let group = Group::start(mode).await.expect("start the group");
    let started = Instant::now();
    let (group, outcome) = timeout(SCENARIO_BOUND, scenario(group))
        .await
        .expect("the scenario ran past its bound");
    let outcome = outcome.and(require(
        started.elapsed() < SCENARIO_BOUND,
        "late scenario result",
    ));
    let Group {
        mut fixture,
        redis,
        split,
        catalog,
    } = group;
    let ended = end_relays(&mut fixture).await;
    let cleanup = fixture.cleanup().await;
    let other_way = if let Some((copy, proxy)) = split {
        let result = proxy
            .shutdown()
            .await
            .map_err(|_| "stop alternate Redis TLS proxy");
        drop(copy);
        result
    } else {
        Ok(())
    };
    drop((catalog, redis));
    assert!(
        outcome.is_ok() && ended.is_ok() && cleanup.is_ok() && other_way.is_ok(),
        "scenario={outcome:?} relays={ended:?} cleanup={cleanup:?} alternate={other_way:?}",
    );
}

/// Every relay ends by itself when it is asked to. One that could not release
/// an owner while Redis was away says so, then and with its exit status; the
/// lease ended that owner.
async fn end_relays(fixture: &mut Fixture) -> GateResult {
    fixture.stop_device().await?;
    let mut outcome = Ok(());
    for mut relay in fixture.relay_processes.drain(..) {
        let request = relay.request_stop().await;
        let status = wait_for_exit(&mut relay, PROCESS_BOUND).await;
        let text = String::from_utf8_lossy(&relay.stderr()).into_owned();
        let reaped = relay.shutdown(PROCESS_BOUND).await;
        let expected = text.contains("left an owner release unsettled");
        if request.is_err()
            || reaped.is_err()
            || !status
                .is_ok_and(|status| status.success() || (expected && status.code() == Some(1)))
        {
            outcome = Err("a relay did not end well");
        }
    }
    outcome
}

macro_rules! scenario {
    ($name:ident, |$group:ident| $body:expr) => {
        scenario!($name, StartMode::Operator, |$group| $body);
    };
    ($name:ident, $mode:expr, |$group:ident| $body:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        #[ignore = "needs redis-server and the built authority and relay programs"]
        async fn $name() {
            in_a_group($mode, |mut $group| async move {
                let outcome: GateResult = async { $body }.await;
                ($group, outcome)
            })
            .await;
        }
    };
}

scenario!(
    default_cluster_processes_stay_pinned_even_after_both_commands,
    StartMode::Pinned,
    |group| {
        group.fixture.stop_authority().await?;
        let old = group.fixture.redis_run.clone();
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        group.bring_back(&mut admin).await?;
        let pending = group.confirmed_but_pending(&mut admin, &old).await?;
        group
            .stays_out(&mut admin, "default-stays-pinned", WATCHED)
            .await?;
        group.all_unready().await?;
        require(
            group.transition(&mut admin).await? == pending,
            "a default relay changed the staged transition",
        )
    }
);

scenario!(
    authorization_transport_also_waits_for_explicit_approval,
    StartMode::AuthorizationTransport,
    |group| {
        group.fixture.stop_authority().await?;
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        require(
            group.rebind(&DECLARED)?.0,
            "stage with the alternate transport",
        )?;
        group
            .stays_out(
                &mut admin,
                "authorization-no-approval",
                Duration::from_secs(5),
            )
            .await?;
        group.all_unready().await?;
        group.bring_back(&mut admin).await?;
        group
            .serves_within("authorization-after-approval", Duration::from_secs(90))
            .await?;
        group.all_ready().await
    }
);

impl Group {
    async fn interrupt_again(&mut self, approve_first: bool) -> GateResult {
        self.fixture.stop_authority().await?;
        let old = self.fixture.redis_run.clone();
        self.redis.kill();
        let mut admin = self.redis.start().await?;
        let pending = redis_run(&mut admin).await?;
        require(self.rebind(&DECLARED)?.0, "stage the first restart")?;
        if approve_first {
            require(
                self.approve(&pending, &DECLARED)?.0,
                "approve before the second interruption",
            )?;
        }
        let before = self.transition(&mut admin).await?;
        require(
            before.0 == old
                && before
                    .1
                    .as_deref()
                    .is_some_and(|marker| marker.starts_with(&format!("group:{old}:{pending}:"))),
            "first transition is not pending",
        )?;
        let authority = self.fixture.state()?;
        self.redis.kill();
        let mut again = self.redis.start().await?;
        let third = redis_run(&mut again).await?;
        require(
            third != old && third != pending,
            "expected three different Redis runs",
        )?;
        for _ in 0..2 {
            let (done, text) = self.rebind(&DECLARED)?;
            require(
                !done
                    && text.contains("fenced recovery")
                    && !text.contains("approve-redis-restart"),
                "a second restart gave a misleading next command",
            )?;
            require(
                self.transition(&mut again).await? == before && self.fixture.state()? == authority,
                "a second restart overwrote a pending transition",
            )?;
        }
        self.stays_out(&mut again, "interrupted-again", Duration::from_secs(5))
            .await?;
        self.all_unready().await
    }
}

scenario!(
    another_restart_before_approval_requires_fenced_recovery,
    |group| group.interrupt_again(false).await
);

scenario!(
    another_restart_after_approval_before_publication_requires_fenced_recovery,
    |group| group.interrupt_again(true).await
);

scenario!(a_group_is_out_until_both_commands_are_given, |group| {
    let before = group
        .catalog
        .current_owner(group.fixture.tenant_id, group.fixture.device_id, Utc::now())
        .await
        .map_err(|_| "read the owner")?
        .ok_or("no owner before the restart")?;
    group.redis.kill();
    let mut admin = group.redis.start().await?;
    let next = redis_run(&mut admin).await?;
    // The device is held for a moment; calls end no later than that.
    sleep(Duration::from_secs(4)).await;
    group.stays_out(&mut admin, "no-command", WATCHED).await?;
    group.authority_ends().await?;

    // Each declaration alone is refused, and nothing moves.
    let state = group.fixture.state()?;
    let before_commands = group.transition(&mut admin).await?;
    require(
        before_commands.0 == group.fixture.redis_run && before_commands.1.is_none(),
        "the transition changed before either command",
    )?;
    for some in [
        &[][..],
        &DECLARED[..1],
        &DECLARED[1..],
        &[DECLARED[0], DECLARED[1], DECLARED[0]],
        &[DECLARED[1], DECLARED[0], DECLARED[1]],
    ] {
        require(!group.rebind(some)?.0, "rebound without both declarations")?;
        require(
            !group.approve(&next, some)?.0,
            "approved without both declarations",
        )?;
        require(
            group.transition(&mut admin).await? == before_commands
                && group.fixture.state()? == state,
            "a refused command changed the binding, transition or approval",
        )?;
    }
    group
        .stays_out(&mut admin, "refused-commands", Duration::from_secs(2))
        .await?;

    let asked = Instant::now();
    group.bring_back(&mut admin).await?;
    let took = group
        .serves_within("after-both-commands", Duration::from_secs(90))
        .await?;
    eprintln!(
        "group restart: served again {took:?} after the authority started, {:?} after the first command",
        asked.elapsed()
    );
    group.all_ready().await?;

    // One owner, and a newer one than before.
    let fresh = RedisCatalog::connect_for_recovery(
        &group.redis.url(),
        group.fixture.inventory["redis_namespace"]
            .as_str()
            .ok_or("namespace")?,
        "authority-incarnation-a",
    )
    .await
    .map_err(|_| "connect to the restarted Redis")?;
    let after = fresh
        .current_owner(group.fixture.tenant_id, group.fixture.device_id, Utc::now())
        .await
        .map_err(|_| "read the owner after the restart")?
        .ok_or("no owner after the restart")?;
    require(
        after.token.epoch > before.token.epoch && after.token.node_id == "relay-b",
        "the device came back without a newer owner epoch",
    )
});

scenario!(
    a_fast_rebind_does_not_reuse_the_old_authoritys_confirmation,
    |group| {
        // The authority can still answer from the last confirmed publication
        // until its next publish attempt discovers the changed Redis run.
        // Exercise that interval, without waiting for the authority to exit.
        let before = group.fixture.publication(None)?;
        let version = before
            .confirmed
            .as_ref()
            .ok_or("no original confirmation")?
            .membership_version;
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        let next = redis_run(&mut admin).await?;
        let (done, said) = group.rebind(&DECLARED)?;
        require(done && said.contains(&next), "early rebind failed")?;
        let pending = group.transition(&mut admin).await?;
        let prefix = format!("group:{}:{next}:", group.fixture.redis_run);
        require(
            next != group.fixture.redis_run
                && pending.0 == group.fixture.redis_run
                && pending
                    .1
                    .as_deref()
                    .and_then(|marker| marker.strip_prefix(&prefix))
                    .is_some_and(|floor| {
                        floor.parse::<u64>().is_ok_and(|value| {
                            (version..u64::MAX).contains(&value) && value.to_string() == floor
                        })
                    }),
            "early rebind did not leave the original run pinned",
        )?;
        // A checkpoint issued during the restart or command cannot prove
        // that any relay still fetched one while the transition was pending.
        let staged = group.fixture.publication(Some(&before))?;
        group
            .stays_out(&mut admin, "relay-command-only", Duration::from_secs(8))
            .await?;
        group.all_unready().await?;
        // The relay saves the verified checkpoint before its Redis read.
        // Sample those durable fences before sampling the allocator again.
        let checkpoints = group
            .fixture
            .relays
            .iter()
            .map(|relay| {
                group
                    .fixture
                    .relay_version(relay)?
                    .checkpoint_version
                    .ok_or("missing relay checkpoint during staging")
            })
            .collect::<GateResult<Vec<_>>>();
        let during = group.fixture.publication(Some(&staged));
        let exit = group.authority_ends().await;
        // Check approval and both monotonic counters even on a premature
        // exit. The old authority may spend a reservation on the dead
        // connection, but cannot confirm a new round or move the binding.
        let during = during?;
        let after = group.fixture.publication(Some(&during))?;
        require(
            after
                .confirmed
                .as_ref()
                .is_some_and(|round| round.membership_version == version)
                && group.transition(&mut admin).await? == pending,
            "the unapproved run advanced confirmation or changed the staged binding",
        )?;
        let checkpoints = checkpoints?;
        eprintln!(
            "fast rebind: membership {} -> {}, checkpoint {} -> staged {} -> {} -> {}, relays {checkpoints:?}, confirmation {version}",
            before.membership_high_water,
            after.membership_high_water,
            before.checkpoint_high_water,
            staged.checkpoint_high_water,
            during.checkpoint_high_water,
            after.checkpoint_high_water,
        );
        exit?;
        staged_checkpoint_progress(
            staged.checkpoint_high_water,
            &checkpoints,
            during.checkpoint_high_water,
        )?;
        require(
            group.approve(&next, &DECLARED)?.0,
            "approve after early rebind",
        )?;
        group.fixture.redis_run = next;
        group.fixture.start_authority().await?;
        group
            .serves_within("after-early-rebind", Duration::from_secs(90))
            .await?;
        group.all_ready().await?;

        // A second restart needs its own commands. Neither the existing
        // transition nor the last confirmed publication can be reused.
        group.fixture.stop_authority().await?;
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        group
            .stays_out(&mut admin, "second-restart", Duration::from_secs(4))
            .await?;
        group.bring_back(&mut admin).await?;
        group
            .serves_within("after-second-restart", Duration::from_secs(90))
            .await?;
        group.all_ready().await
    }
);

scenario!(
    losing_the_commit_reply_before_another_restart_requires_a_cold_participant,
    StartMode::Pinned,
    |group| {
        // Only the third member opts in. Route its Redis traffic through
        // the fault proxy so every concurrent lane misses the A to B commit.
        let binary = group.fixture.relay_binary.clone();
        let path = group.fixture.relays[2].config.clone();
        let original = fs::read(&path).map_err(|_| "read third relay configuration")?;
        group.stop_third().await?;
        let fault = FaultProxy::start(group.redis.address).await?;
        let tls = group.route_third_redis(fault.address()).await?;
        group.start_third(&binary, true).await?;
        group.call(2, "before-missed-commit").await?;

        group.fixture.stop_authority().await?;
        let initial = group.fixture.redis_run.clone();
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        let middle = redis_run(&mut admin).await?;
        fault.lose_restart_replies(&initial, &middle)?;
        group.bring_back(&mut admin).await?;
        group.wait_for_fresh_publication().await?;
        fault.wait_committed_cut().await?;
        let (bound, record) = group.transition(&mut admin).await?;
        require(
            bound == middle
                && record.as_deref().is_some_and(|marker| {
                    marker.starts_with(&format!("group:{initial}:{middle}:"))
                }),
            "the dropped reply did not follow a committed A to B transition",
        )?;

        // Redis and the authority agree on B. The only participant still
        // knows A and cannot use a fresh B to C publication to skip a run.
        group.fixture.stop_authority().await?;
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        group.bring_back(&mut admin).await?;
        let pending = group.confirmed_but_pending(&mut admin, &middle).await?;
        fault
            .wait_for_stale_source_refusal(&group.fixture.redis_run)
            .await?;
        let (done, advice) = group.rebind(&DECLARED)?;
        require(
            done && advice.contains("cold start") && advice.contains("fenced recovery"),
            "the pending command omitted the cold-start decision",
        )?;
        group
            .stays_out(&mut admin, "missed-commit", Duration::from_secs(5))
            .await?;
        group.all_unready().await?;
        require(
            group.transition(&mut admin).await? == pending,
            "a relay skipped the missed binding",
        )?;

        // Both restarts used the same intact AOF and each previous Redis
        // child was reaped. Stop the old processes, keep their version files
        // and start one participant cold before starting either pinned peer.
        end_relays(&mut group.fixture).await?;
        tls.shutdown()
            .await
            .map_err(|_| "stop third relay TLS proxy")?;
        fault.shutdown().await?;
        fs::write(path, original).map_err(|_| "restore third relay configuration")?;
        let participant = group.spawn_member(2, &binary, true).await?;
        group.wait_for_commit(&mut admin, &pending).await?;
        for index in 0..2 {
            let pinned = group.spawn_member(index, &binary, false).await?;
            group.fixture.relay_processes.push(pinned);
        }
        group.fixture.relay_processes.push(participant);
        group.all_ready().await?;
        group
            .serves_within("cold-recovery", Duration::from_secs(60))
            .await?;
        group.call(2, "through-cold-participant").await
    }
);

scenario!(a_single_relay_rebind_cannot_move_a_serving_group, |group| {
    group.fixture.stop_authority().await?;
    group.redis.kill();
    let mut admin = group.redis.start().await?;
    let next = redis_run(&mut admin).await?;
    // Even with a fresh publication, merely changing the run binding
    // as a single relay would is not the two-declaration group command.
    let catalog = RedisCatalog::connect_for_recovery(
        &group.redis.url(),
        group.fixture.inventory["redis_namespace"]
            .as_str()
            .ok_or("namespace")?,
        "authority-incarnation-a",
    )
    .await
    .map_err(|_| "connect to the restarted Redis")?;
    catalog
        .rebind_restarted_redis_run()
        .await
        .map_err(|_| "single-relay rebind")?;
    require(
        group.approve(&next, &DECLARED)?.0,
        "approve on the authority only",
    )?;
    group.fixture.redis_run = next;
    group.fixture.start_authority().await?;
    group.wait_for_fresh_publication().await?;
    group
        .stays_out(&mut admin, "single-relay-rebind", WATCHED)
        .await?;
    group.all_unready().await
});

scenario!(
    a_device_revoked_just_before_the_restart_stays_out,
    |group| {
        let revoked = recovery::Revocations::new(&group.fixture)?;
        revoked.credential_probe(false).await?;
        let config = group.fixture.relays[2].config.clone();
        revoked.revoke(&group.fixture, &config).await?;
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        group.authority_ends().await?;
        group.bring_back(&mut admin).await?;
        group
            .serves_within("after-a-revocation", Duration::from_secs(90))
            .await?;
        revoked.denied(&group.fixture).await
    }
);

scenario!(
    serving_relays_refuse_an_older_copy_whatever_the_operator_says,
    |group| {
        let old_run = group.fixture.redis_run.clone();
        let revoked = recovery::Revocations::new(&group.fixture)?;
        revoked.credential_probe(false).await?;
        let older = group.redis.directory.path().join("older");
        OwnRedis::copy(&group.redis.data(), &older)?;
        let config = group.fixture.relays[2].config.clone();
        revoked.revoke(&group.fixture, &config).await?;
        revoked.denied(&group.fixture).await?;
        // Allow idle relays to observe the new generation as well.
        sleep(Duration::from_secs(2)).await;
        group.redis.kill();
        OwnRedis::copy(&older, &group.redis.data())?;
        let mut admin = group.redis.start().await?;
        let namespace = group.fixture.inventory["redis_namespace"]
            .as_str()
            .ok_or("namespace")?;
        revoked
            .raw_flags(&group.fixture, &mut admin, namespace, true)
            .await?;
        group.authority_ends().await?;
        group.bring_back(&mut admin).await?;
        let pending = group.confirmed_but_pending(&mut admin, &old_run).await?;
        group.stays_out(&mut admin, "older-copy", WATCHED).await?;
        // A refusal at the former owner alone leaves two other possible
        // entry points. Check the relays that were idle at revocation too.
        group.all_unready().await?;
        let device =
            DeviceProbe::start(&group.fixture, &mut admin, revoked.device_config()).await?;
        require(
            device.check(&mut admin).await? == DeviceEvidence::ControlRefused,
            "older copy did not refuse the second device before upgrade",
        )?;
        eprintln!(
            "older-copy device: control=503/CLUSTER_UNREADY/not_dispatched owner_epoch=unchanged"
        );
        require(
            group.transition(&mut admin).await? == pending,
            "a relay moved the binding or replaced the older copy's pending transition",
        )
    }
);

scenario!(
    the_authority_restarted_with_redis_waits_for_its_command,
    |group| {
        group.redis.kill();
        group.fixture.stop_authority().await?;
        let mut admin = group.redis.start().await?;
        // Immediate refusal can win the race with the listener probe.
        // Capture the completed process and require its exact refusal.
        group.fixture.spawn_authority().await?;
        group.authority_ends().await?;
        group.bring_back(&mut admin).await?;
        group
            .serves_within("authority-restarted-too", Duration::from_secs(90))
            .await
            .map(drop)
    }
);

scenario!(
    an_early_legacy_start_cannot_accept_or_erase_a_pending_transition,
    |group| {
        let older =
            PathBuf::from(env::var_os("TUNNEL_OLDER_RELAY_BIN").ok_or("TUNNEL_OLDER_RELAY_BIN")?);
        group.stop_third().await?;
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        let next = redis_run(&mut admin).await?;
        require(
            group.rebind(&DECLARED)?.0,
            "stage the restart for a mixed group",
        )?;
        let before = group.transition(&mut admin).await?;
        require(
            before.0 == group.fixture.redis_run && before.1.is_some(),
            "staging moved the binding",
        )?;
        let mut legacy = ManagedProcess::spawn(
            "group-restart-early-legacy",
            common::relay_serve_process_spec(&older)
                .arg("--config")
                .arg(group.fixture.relays[2].config.display().to_string()),
        )
        .await
        .map_err(|_| "start the earlier relay while approval is pending")?;
        let exit = wait_for_exit(&mut legacy, PROCESS_BOUND).await;
        let refused = String::from_utf8_lossy(&legacy.stderr())
            .lines()
            .any(|line| {
                line.contains("stage=authority_identity") && line.contains("class=run_changed")
            });
        legacy
            .shutdown(PROCESS_BOUND)
            .await
            .map_err(|_| "reap the earlier relay")?;
        require(
            exit.is_ok_and(|status| !status.success()) && refused,
            "legacy startup did not refuse the pending run",
        )?;
        require(
            group.transition(&mut admin).await? == before,
            "legacy startup changed the pending transition",
        )?;
        group.authority_ends().await?;
        require(
            group.approve(&next, &DECLARED)?.0,
            "approve after legacy refusal",
        )?;
        group.fixture.redis_run = next;
        group.fixture.start_authority().await?;
        group.wait_for_fresh_publication().await?;
        // Observe the commit before trying the old binary again. A
        // supervisor retry must not be what finishes this transition.
        group.wait_for_commit(&mut admin, &before).await?;
        group.start_third(&older, false).await?;
        group.check_rejoined_third().await?;
        let after = group.transition(&mut admin).await?;
        require(
            after.0 == group.fixture.redis_run && after.1 == before.1,
            "legacy startup erased a committed record",
        )
    }
);

scenario!(
    an_older_relay_of_the_group_needs_a_restart_of_its_own,
    |group| {
        let older =
            PathBuf::from(env::var_os("TUNNEL_OLDER_RELAY_BIN").ok_or("TUNNEL_OLDER_RELAY_BIN")?);
        group.replace_third_relay(&older).await?;
        group.fixture.canary("with-an-older-relay").await?;
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        group.authority_ends().await?;
        group.bring_back(&mut admin).await?;
        let took = group
            .serves_within("beside-an-older-relay", Duration::from_secs(90))
            .await?;
        eprintln!("group restart: beside an older relay {took:?}");
        group.require_third_pinned().await?;
        let before = group.transition(&mut admin).await?;
        require(
            before.0 == group.fixture.redis_run && before.1.is_some(),
            "missing committed transition",
        )?;
        group.replace_third_relay(&older).await?;
        require(
            group.transition(&mut admin).await? == before,
            "older relay erased the transition",
        )?;
        group.check_rejoined_third().await
    }
);

impl Group {
    async fn require_third_pinned(&self) -> GateResult {
        let relay = &self.fixture.relays[2];
        let ca = &self.fixture.pki.server_ca.certificate_der;
        for (path, expected) in [("/livez", 200), ("/readyz", 503)] {
            let started = Instant::now();
            let (status, _) = common::health_request(relay.consumer, ca, path)
                .await
                .map_err(|_| "pinned relay health unavailable")?;
            require(
                status == expected,
                "the pinned member did not stay live and unready",
            )?;
            require(
                started.elapsed() < common::PROBE_TIMEOUT,
                "late pinned relay health",
            )?;
        }
        self.probe(2, "pinned-third").await?.require_refusal()?;
        eprintln!("pinned-third: consumer=503/CLUSTER_UNREADY/not_dispatched");
        Ok(())
    }

    async fn check_rejoined_third(&mut self) -> GateResult {
        self.serves_within("older-relay-restarted", Duration::from_secs(90))
            .await?;
        self.all_ready().await?;
        self.call(2, "through-restarted-relay").await
    }

    async fn stop_third(&mut self) -> GateResult {
        require(
            self.fixture.relay_processes.len() == 3,
            "missing third relay",
        )?;
        let mut process = self.fixture.relay_processes.pop().ok_or("third relay")?;
        process
            .request_stop()
            .await
            .map_err(|_| "signal the third relay")?;
        let status = process
            .shutdown(PROCESS_BOUND)
            .await
            .map_err(|_| "stop the third relay")?;
        require(status.success(), "third relay did not stop cleanly")
    }

    /// Start the replacement pinned, just like an unmodified release.
    async fn replace_third_relay(&mut self, binary: &Path) -> GateResult {
        self.stop_third().await?;
        self.start_third(binary, false).await
    }

    async fn spawn_member(
        &self,
        index: usize,
        binary: &Path,
        opt_in: bool,
    ) -> GateResult<ManagedProcess> {
        let mut spec = common::relay_serve_process_spec(binary)
            .arg("--config")
            .arg(self.fixture.relays[index].config.display().to_string());
        if opt_in {
            spec = spec.arg(ALLOW_RESTART);
        }
        ManagedProcess::spawn("group-restart-replacement-relay", spec)
            .await
            .map_err(|_| "start replacement relay")
    }

    async fn start_third(&mut self, binary: &Path, opt_in: bool) -> GateResult {
        require(
            self.fixture.relay_processes.len() == 2,
            "third relay is still running",
        )?;
        // As its supervisor does: a relay that starts again needs a newer
        // record of its group than the one it noted, and ends without it.
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            require(
                Instant::now() < deadline,
                "replacement relay startup deadline",
            )?;
            let relay = &self.fixture.relays[2];
            let mut process = self.spawn_member(2, binary, opt_in).await?;
            let readiness = Instant::now() + common::READY_DEADLINE;
            let ready = wait_for_ready(
                &mut process,
                relay.consumer,
                &self.fixture.pki.server_ca.certificate_der,
            )
            .await;
            let completed = Instant::now();
            if ready.is_ok() || completed >= deadline {
                self.fixture.relay_processes.push(process);
                ready.map_err(|_| "the replacement relay did not become ready")?;
                return require(
                    completed < deadline.min(readiness),
                    "replacement relay became ready too late",
                );
            }
            process
                .shutdown(PROCESS_BOUND)
                .await
                .map_err(|_| "reap unready replacement relay")?;
            sleep(Duration::from_secs(1)).await;
        }
    }
}

fn control_url(relay: &Relay) -> String {
    format!("wss://localhost:{}/v1/tunnel/control", relay.device.port())
}

impl Group {
    fn second_device(&self) -> ConnectConfig {
        let mut config = self.fixture.client_config.clone();
        config.relay_url = control_url(&self.fixture.relays[1]);
        config
    }

    /// Change only the third member's Redis route, leaving the authority,
    /// operator commands and the other members on their original route.
    async fn route_third_redis(&self, upstream: SocketAddr) -> GateResult<RedisTlsProxy> {
        let identity = self.fixture.pki.issue_server("other-way-redis");
        let identity = identity.map_err(|_| "second Redis TLS identity")?;
        let tls = load_server_config_from_pem(
            identity.certificate_pem.as_bytes(),
            identity.private_key_pem.as_bytes(),
            None,
        )
        .map_err(|_| "second Redis TLS")?;
        let proxy = RedisTlsProxy::bind(upstream, tls)
            .await
            .map_err(|_| "second Redis proxy")?;
        let serving = self.fixture.proxy.as_ref().ok_or("Redis proxy")?.url();
        let path = self.fixture.relays[2].config.clone();
        let config = fs::read_to_string(&path).map_err(|_| "read the third relay's config")?;
        require(
            config.matches(&serving).count() == 1,
            "the third relay names Redis more than once",
        )?;
        fs::write(&path, config.replace(&serving, &proxy.url()))
            .map_err(|_| "write the third relay's config")?;
        Ok(proxy)
    }

    /// Move the third relay to the second address of Redis, and the device to
    /// that relay.
    async fn third_relay_takes_the_other_way(&mut self) -> GateResult<RedisTlsProxy> {
        let proxy = self.route_third_redis(self.redis.second_address()?).await?;
        self.fixture.stop_device().await?;
        let binary = self.fixture.relay_binary.clone();
        self.stop_third().await?;
        self.start_third(&binary, true).await?;
        self.fixture.client_config.relay_url = control_url(&self.fixture.relays[2]);
        let started = Instant::now();
        loop {
            self.fixture.connector = ready_session(self.fixture.client_config.clone()).await?;
            require(
                started.elapsed() < PROCESS_BOUND * 2,
                "the device did not join",
            )?;
            if self.fixture.connector.is_some() {
                break;
            }
            sleep(Duration::from_millis(500)).await;
        }
        // The others route to a relay that is back once its peers have seen it.
        let started = Instant::now();
        loop {
            let served = self.probe(0, "to-the-other-way").await?.served()?;
            require(
                started.elapsed() < PUBLISH_BOUND,
                "no route to the third relay",
            )?;
            if served {
                break;
            }
            sleep(Duration::from_millis(500)).await;
        }
        self.call(2, "on-the-other-way").await?;
        Ok(proxy)
    }

    async fn call(&self, relay: usize, phase: &'static str) -> GateResult {
        let token = &self.fixture.consumer_token;
        self.fixture.canary_at(relay, phase, token, false).await
    }

    async fn start_split(&mut self) -> GateResult<redis::aio::MultiplexedConnection> {
        let alternate = self.third_relay_takes_the_other_way().await?;
        let mut copy = self.redis.split().await?;
        let admin = copy.start().await?;
        self.split = Some((copy, alternate));
        Ok(admin)
    }
}

// The sharpest case: Redis runs twice, the third relay still works with the
// old one, and everything else reaches a copy.
scenario!(
    two_live_redis_without_the_commands_have_one_owner,
    |group| {
        let mut admin = group.start_split().await?;
        let split = Instant::now();
        let device = DeviceProbe::start(&group.fixture, &mut admin, group.second_device()).await?;
        let original = group
            .fixture
            .connector
            .as_ref()
            .and_then(|handle| handle.status_snapshot().epoch)
            .ok_or("missing original device epoch")?;
        device.require_copy(&group.fixture.redis_run, original)?;
        let mut watch = RefusalWatch::default();
        let mut served = None;
        let watched = Duration::from_secs(75);
        while split.elapsed() < watched {
            let old = group.probe(2, "old-relay").await?;
            old.record_old_echo(&mut served, split.elapsed(), watched)?;
            watch.canary(group.probe(1, "no-command-copy").await?)?;
            watch.device(device.check(&mut admin).await?, split.elapsed() < watched)?;
            sleep(Duration::from_millis(250)).await;
        }
        device.finish(&mut admin, "no-command-copy", watch).await?;
        let served = served.ok_or("no completed old-relay echo within the split watch")?;
        eprintln!("two Redis, no command: last timely old-relay echo at {served:?}");
        group.authority_ends().await
    }
);

// The operator says that nothing reaches the old Redis, and is wrong.
scenario!(two_live_redis_and_a_wrong_word_end_the_old_owner, |group| {
    let mut admin = group.start_split().await?;
    let split = Instant::now();
    group.call(2, "right-after-the-split").await?;

    // Where the old Redis is still the one that answers, a command finds
    // nothing to do, and the authority has no other run to approve.
    let old_run = group.fixture.redis_run.clone();
    let config = group.fixture.relays[2].config.display().to_string();
    let mut arguments = vec!["rebind-redis-run", "--config", &config];
    arguments.extend(DECLARED);
    let (done, said) = operate(&group.fixture.relay_binary, &arguments)?;
    require(
        done && said.contains(&old_run) && said.contains("nothing changed"),
        "rebind-redis-run changed the old Redis",
    )?;
    // An operator who is quick stops the authority before it ends by itself.
    group.fixture.stop_authority().await?;
    require(
        !group.approve(&old_run, &DECLARED)?.0,
        "the authority approved the run that it had",
    )?;

    group.bring_back(&mut admin).await?;
    eprintln!(
        "two Redis, wrong word: given {:?} after the split",
        split.elapsed()
    );
    let mut session = None;
    let service = group.watch_split(split, &mut session).await;
    let disconnected = if let Some(session) = session {
        stop_second(&session).await
    } else {
        Ok(())
    };
    // Reap and diagnose the replacement while Redis B and both TLS paths
    // are still live, even if a service or publication assertion failed.
    let stopped = group.fixture.stop_authority().await;
    if service.is_err() || disconnected.is_err() || stopped.is_err() {
        eprintln!(
            "split failure: service={service:?} device={disconnected:?} authority={stopped:?}"
        );
    }
    service.and(disconnected).and(stopped)?;
    // Dropping the copy before shutdown used to make a clean stop depend
    // on the publication timer. Both real runs must still answer here.
    let mut old = admin_connection(&format!("redis://{}/0", group.redis.second_address()?)).await?;
    require(
        redis_run(&mut old).await? == old_run
            && redis_run(&mut admin).await? == group.fixture.redis_run
            && group.transition(&mut admin).await?.0 == group.fixture.redis_run,
        "a split Redis run or its committed binding was lost during shutdown",
    )
});

impl Group {
    fn replacement_running(&mut self) -> GateResult {
        let authority = self
            .fixture
            .authority
            .as_mut()
            .ok_or("missing replacement authority")?;
        require(
            authority
                .try_wait()
                .map_err(|_| "replacement authority status")?
                .is_none(),
            "replacement authority exited during split service",
        )
    }

    async fn watch_split(
        &mut self,
        split: Instant,
        session: &mut Option<ConnectionHandle>,
    ) -> GateResult {
        let deadline = split + Duration::from_secs(150);
        tokio::time::timeout_at(deadline.into(), self.sample_split(split, session))
            .await
            .map_err(|_| "split observation deadline")??;
        require(Instant::now() < deadline, "split observation deadline")
    }

    async fn sample_split(
        &mut self,
        split: Instant,
        session: &mut Option<ConnectionHandle>,
    ) -> GateResult {
        let mut old_served = None;
        let first = FirstEcho::default();
        let mut rounds: Option<SplitRounds> = None;
        let mut ticks = tokio::time::interval(SAMPLE_INTERVAL);
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            self.replacement_running()?;
            if session.is_none() {
                *session = ready_session(self.second_device()).await?;
            }
            let fixture = &self.fixture;
            // exchange_at calls this checker on the bounded body, before
            // dropping the sender or waiting for the HTTP connection task.
            let new = fixture.exchange_at(
                1,
                "new-owner",
                &fixture.consumer_token,
                |status, body, expected| {
                    first.check(status, body, expected, || fixture.publication(None))
                },
            );
            let observe = |event| {
                if let Some(checked) = first.start_if_checked(&mut rounds)? {
                    require(
                        session.is_some(),
                        "new owner answered without a new session",
                    )?;
                    eprintln!(
                        "two Redis, wrong word: last completed old echo {old_served:?}, first checked new echo {:?}",
                        checked.into_std().saturating_duration_since(split)
                    );
                }
                match event {
                    Event::OldEchoComplete => old_served = Some(split.elapsed()),
                    Event::NewEchoComplete => {
                        require(rounds.is_some(), "new echo missing its checked baseline")?
                    }
                    Event::Tick => {
                        if let Some(watch) = &mut rounds {
                            watch.sample(fixture)?;
                        }
                    }
                }
                Ok(())
            };
            let sent = tokio::time::Instant::now();
            let (old, new) =
                observe_pair(&mut ticks, self.probe(2, "old-owner"), new, observe).await?;
            if let Some(watch) = &mut rounds {
                // This includes the very first new echo. Complete every
                // in-flight pair even when the second adoption arrives.
                if watch.check_pair(sent, old, new)? {
                    return self.replacement_running();
                }
                ticks.tick().await;
                watch.sample(fixture)?;
            } else {
                if matches!(old, CanaryReply::UnknownExecution)
                    || matches!(new, CanaryReply::UnknownExecution)
                {
                    eprintln!("split before takeover: old={old:?} new={new:?}");
                }
                sleep(SAMPLE_INTERVAL).await;
            }
        }
    }
}

// The first command only stages one whole transition. The authority
// replaces the durable state as one file. Neither may tear.
scenario!(the_commands_can_be_cut_off_and_given_again, |group| {
    let old_run = group.fixture.redis_run.clone();
    group.redis.kill();
    let mut admin = group.redis.start().await?;
    let next = redis_run(&mut admin).await?;
    group.authority_ends().await?;

    let relay = group.config();
    let mut rebind = vec!["rebind-redis-run", "--config", &relay];
    rebind.extend(DECLARED);
    let transition = format!("group:{old_run}:{next}:");
    let mut staged_at = None;
    let mut staged = None;
    for delay in (0..400).step_by(20) {
        cut_off(&group.fixture.relay_binary, &rebind, delay).await?;
        let (run, proof) = group.transition(&mut admin).await?;
        require(run == old_run, "the relay command alone moved the binding")?;
        if let Some(expected) = &staged {
            require(
                proof.as_ref() == Some(expected),
                "a repeated command changed the staged transition",
            )?;
        } else if let Some(marker) = proof {
            require(
                marker.strip_prefix(&transition).is_some_and(|floor| {
                    floor
                        .parse::<u64>()
                        .is_ok_and(|version| floor == version.to_string())
                }),
                "a partial restart record",
            )?;
            staged_at = Some(delay);
            staged = Some(marker);
        }
    }
    let (done, said) = operate(&group.fixture.relay_binary, &rebind)?;
    require(done && said.contains(&next), "the repeated command failed")?;
    let (done, said) = operate(&group.fixture.relay_binary, &rebind)?;
    require(
        done && said.contains("nothing changed") && said.contains("expected_redis_run_id"),
        "a second time was not harmless",
    )?;

    let authority = group.fixture.config.display().to_string();
    let mut approve = vec![
        "approve-redis-restart",
        "--config",
        &authority,
        "--previous-redis-run-id",
        &old_run,
        "--expected-redis-run-id",
        &next,
    ];
    approve.extend(DECLARED);
    let mut approved_at = None;
    let before = group.fixture.state()?;
    let mut expected = before.clone();
    expected["expected_redis_run_id"] = next.clone().into();
    expected["confirmed"] = serde_json::Value::Null;
    for delay in (0..60).step_by(3) {
        cut_off(&group.fixture.authority_binary, &approve, delay).await?;
        let state = group.fixture.state()?;
        let run = state["expected_redis_run_id"]
            .as_str()
            .ok_or("no approved run")?;
        require(
            state == before || state == expected,
            "a partial authority approval",
        )?;
        require(
            approved_at.is_none() || run == next,
            "the approval went back",
        )?;
        if run == next && approved_at.is_none() {
            approved_at = Some(delay);
        }
    }
    eprintln!("cut off: staged after {staged_at:?} ms, approved after {approved_at:?} ms");
    // Whole by now, or done by this one; then refused, with nothing changed.
    let _ = operate(&group.fixture.authority_binary, &approve)?;
    let approved = group.fixture.state()?;
    require(approved == expected, "the repeated approval did not take")?;
    require(
        !operate(&group.fixture.authority_binary, &approve)?.0
            && group.fixture.state()? == approved,
        "a second approval was not harmless",
    )?;

    let (bound, pending) = group.transition(&mut admin).await?;
    require(
        bound == old_run && pending.is_some(),
        "approval alone moved the run",
    )?;
    group.fixture.redis_run = next;
    group.fixture.start_authority().await?;
    group
        .serves_within("after-cut-off-commands", Duration::from_secs(90))
        .await?;
    let (bound, committed) = group.transition(&mut admin).await?;
    require(
        bound == group.fixture.redis_run && committed == pending,
        "the committed record changed",
    )?;
    // Also beside a group that serves.
    let (done, said) = operate(&group.fixture.relay_binary, &rebind)?;
    require(done && said.contains("nothing changed"), "a late repeat")?;
    group.call(0, "after-a-late-repeat").await
});

/// Start this command and kill it after so many milliseconds.
async fn cut_off(binary: &Path, arguments: &[&str], after: u64) -> GateResult {
    let mut child = Command::new(binary)
        .args(arguments)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "start a command to cut off")?;
    sleep(Duration::from_millis(after)).await;
    let _ = child.kill();
    child.wait().map(drop).map_err(|_| "reap a command")
}
