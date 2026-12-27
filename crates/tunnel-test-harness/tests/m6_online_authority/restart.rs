//! M6-C950: Redis restarts under a group of three real relays and the real
//! authority. The group stays out until the operator says, once for the relays
//! and once for the authority, that Redis came back in place.
//!
//! Each test owns a `redis-server` of its own on a loopback port, started and
//! ended here: `TUNNEL_REDIS_SERVER_BIN`, or the one on the path.

use super::*;
use std::process::{Child, Command, Stdio};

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

struct Group {
    fixture: Fixture,
    redis: OwnRedis,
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
    async fn start() -> GateResult<Self> {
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
        let mut fixture = Fixture::create(
            redis.address,
            &namespace,
            &username,
            &password,
            catalog.bound_redis_run_id(),
            &catalog,
        )
        .await?;
        fixture.start_authority().await?;
        let client = fixture.client(&fixture.relays[0].identity)?;
        fixture.wait_checkpoint(&client).await?;
        fixture.start_relays().await?;
        fixture.connect_device().await?;
        fixture.canary("before-the-restart").await?;
        Ok(Self {
            fixture,
            redis,
            catalog,
        })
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
        let mut process = self.fixture.authority.take().ok_or("authority missing")?;
        let status = wait_for_exit(&mut process, Duration::from_secs(50))
            .await
            .map_err(|_| "the authority went on with another Redis run")?;
        let output = process.stderr();
        let diagnostic = String::from_utf8_lossy(&output);
        let refused = diagnostic
            .contains("Redis run differs from independent durable approval; recovery required")
            || diagnostic.contains(
                "membership publication conflict; independent authority state review required",
            );
        process
            .shutdown(Duration::from_millis(100))
            .await
            .map_err(|_| "reap the authority after refusal")?;
        require(
            !status.success() && refused,
            "authority did not refuse the changed run",
        )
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

    /// One call, by a device that joins again if it has to: the connector
    /// library ends with its session.
    async fn is_answered(&mut self, phase: &'static str) -> bool {
        if self.fixture.canary(phase).await.is_ok() {
            return true;
        }
        let _ = self.fixture.stop_device().await;
        self.fixture.connect_device().await.is_ok() && self.fixture.canary(phase).await.is_ok()
    }

    async fn serves_within(
        &mut self,
        phase: &'static str,
        bound: Duration,
    ) -> GateResult<Duration> {
        let started = Instant::now();
        loop {
            if self.is_answered(phase).await {
                return Ok(started.elapsed());
            }
            require(started.elapsed() < bound, "the group did not serve again")?;
            sleep(Duration::from_millis(200)).await;
        }
    }

    async fn stays_out(&mut self, phase: &'static str, watched: Duration) -> GateResult {
        let started = Instant::now();
        while started.elapsed() < watched {
            require(
                !self.is_answered(phase).await,
                "a call was answered without the operator's word",
            )?;
            sleep(Duration::from_millis(500)).await;
        }
        Ok(())
    }

    async fn all_unready(&self) -> GateResult {
        for relay in &self.fixture.relays {
            let (status, _) = common::health_request(
                relay.consumer,
                &self.fixture.pki.server_ca.certificate_der,
                "/readyz",
            )
            .await
            .map_err(|_| "read a relay's readiness")?;
            require(status == 503, "a relay accepted an unapproved or older run")?;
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
            wait_for_ready(
                process,
                relay.consumer,
                &fixture.pki.server_ca.certificate_der,
            )
            .await
            .map_err(|_| "a serving relay did not return to readiness")?;
        }
        Ok(())
    }
}

async fn in_a_group<F>(scenario: impl FnOnce(Group) -> F + Send + 'static)
where
    F: Future<Output = (Group, GateResult)> + Send + 'static,
{
    let group = Group::start().await.expect("start the group");
    let (group, outcome) = timeout(SCENARIO_BOUND, scenario(group))
        .await
        .expect("the scenario ran past its bound");
    let Group {
        mut fixture,
        redis,
        catalog,
    } = group;
    let ended = end_relays(&mut fixture).await;
    let cleanup = fixture.cleanup().await;
    drop((catalog, redis));
    outcome.expect("the scenario");
    ended.and(cleanup).expect("end the group");
}

/// Every relay ends by itself when it is asked to. One that could not release
/// an owner while Redis was away says so, then and with its exit status; the
/// lease ended that owner.
async fn end_relays(fixture: &mut Fixture) -> GateResult {
    fixture.stop_device().await?;
    let mut outcome = Ok(());
    for mut relay in fixture.relay_processes.drain(..) {
        let _ = relay.request_stop().await;
        let status = wait_for_exit(&mut relay, PROCESS_BOUND).await;
        let text = String::from_utf8_lossy(&relay.stderr()).into_owned();
        let _ = relay.shutdown(PROCESS_BOUND).await;
        let expected = text.contains("left an owner release unsettled");
        if !status.is_ok_and(|status| status.success() || (expected && status.code() == Some(1))) {
            outcome = Err("a relay did not end well");
        }
    }
    outcome
}

macro_rules! scenario {
    ($name:ident, |$group:ident| $body:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        #[ignore = "needs redis-server and the built authority and relay programs"]
        async fn $name() {
            in_a_group(|mut $group| async move {
                let outcome: GateResult = async { $body }.await;
                ($group, outcome)
            })
            .await;
        }
    };
}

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
    group.stays_out("no-command", WATCHED).await?;
    group.authority_ends().await?;

    // Each declaration alone is refused, and nothing moves.
    let state = group.fixture.state()?;
    let binding = format!(
        "tunnel-catalog:{}:meta:redis_run_id",
        group.fixture.inventory["redis_namespace"]
            .as_str()
            .ok_or("namespace")?
    );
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
        let run: String = redis::cmd("GET")
            .arg(&binding)
            .query_async(&mut admin)
            .await
            .map_err(|_| "read the unchanged run")?;
        require(
            run == group.fixture.redis_run && group.fixture.state()? == state,
            "a refused command changed the binding or approval",
        )?;
    }
    group
        .stays_out("refused-commands", Duration::from_secs(2))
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
        group.redis.kill();
        let mut admin = group.redis.start().await?;
        let next = redis_run(&mut admin).await?;
        let (done, said) = group.rebind(&DECLARED)?;
        require(done && said.contains(&next), "early rebind failed")?;
        group
            .stays_out("relay-command-only", Duration::from_secs(8))
            .await?;
        group.all_unready().await?;
        group.authority_ends().await?;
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
            .stays_out("second-restart", Duration::from_secs(4))
            .await?;
        group.bring_back(&mut admin).await?;
        group
            .serves_within("after-second-restart", Duration::from_secs(90))
            .await?;
        group.all_ready().await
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
    let client = group.fixture.client(&group.fixture.relays[0].identity)?;
    group.fixture.wait_checkpoint(&client).await?;
    group.stays_out("single-relay-rebind", WATCHED).await?;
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
        let older = group.redis.directory.path().join("older");
        OwnRedis::copy(&group.redis.data(), &older)?;
        let revoked = recovery::Revocations::new(&group.fixture)?;
        let config = group.fixture.relays[2].config.clone();
        revoked.revoke(&group.fixture, &config).await?;
        // The relays read the change within half a second.
        sleep(Duration::from_secs(2)).await;
        group.redis.kill();
        OwnRedis::copy(&older, &group.redis.data())?;
        let mut admin = group.redis.start().await?;
        group.authority_ends().await?;
        group.bring_back(&mut admin).await?;
        group.stays_out("older-copy", WATCHED).await?;
        // A refusal at the former owner alone leaves two other possible
        // entry points. Check the relays that were idle at revocation too.
        group.all_unready().await?;
        revoked.credential_probe_fails().await
    }
);

scenario!(
    the_authority_restarted_with_redis_waits_for_its_command,
    |group| {
        group.redis.kill();
        group.fixture.stop_authority().await?;
        let mut admin = group.redis.start().await?;
        group.fixture.start_authority().await?;
        group.authority_ends().await?;
        group.bring_back(&mut admin).await?;
        group
            .serves_within("authority-restarted-too", Duration::from_secs(90))
            .await
            .map(drop)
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
            .await;
        eprintln!("group restart: beside an older relay {took:?}");
        require(
            !group.third_is_ready().await,
            "an older relay followed the command",
        )?;
        group.replace_third_relay(&older).await?;
        group
            .serves_within("older-relay-restarted", Duration::from_secs(90))
            .await
            .map(drop)
    }
);

impl Group {
    async fn third_is_ready(&mut self) -> bool {
        let address = self.fixture.relays[2].consumer;
        let authority = self.fixture.pki.server_ca.certificate_der.clone();
        let Some(process) = self.fixture.relay_processes.get_mut(2) else {
            return false;
        };
        timeout(
            Duration::from_secs(3),
            wait_for_ready(process, address, &authority),
        )
        .await
        .is_ok_and(|ready| ready.is_ok())
    }

    /// End the third relay and start this program in its place.
    async fn replace_third_relay(&mut self, binary: &Path) -> GateResult {
        let mut process = self.fixture.relay_processes.remove(2);
        let _ = process.request_stop().await;
        let _ = process.shutdown(PROCESS_BOUND).await;
        // As its supervisor does: a relay that starts again needs a newer
        // record of its group than the one it noted, and ends without it.
        let started = Instant::now();
        loop {
            let relay = &self.fixture.relays[2];
            let mut process = ManagedProcess::spawn(
                "group-restart-older-relay",
                common::relay_serve_process_spec(binary)
                    .arg("--config")
                    .arg(relay.config.display().to_string()),
            )
            .await
            .map_err(|_| "start the older relay")?;
            let ready = wait_for_ready(
                &mut process,
                relay.consumer,
                &self.fixture.pki.server_ca.certificate_der,
            )
            .await;
            if ready.is_ok() || started.elapsed() > Duration::from_secs(60) {
                self.fixture.relay_processes.push(process);
                return ready.map_err(|_| "the older relay did not become ready");
            }
            let _ = process.shutdown(PROCESS_BOUND).await;
            sleep(Duration::from_secs(1)).await;
        }
    }
}

/// A second session of the device of the test, at the second relay.
async fn second_session(fixture: &Fixture, relay: usize) -> Option<ConnectionHandle> {
    let mut config = fixture.client_config.clone();
    config.relay_url = control_url(&fixture.relays[relay]);
    let connected = timeout(PROCESS_BOUND, connect(ConnectOptions::new(config))).await;
    let mut session = connected.ok()?.ok()?;
    match timeout(PROCESS_BOUND, session.wait_ready()).await {
        Ok(Ok(_)) => Some(session),
        _ => {
            let _ = timeout(PROCESS_BOUND, session.stop()).await;
            None
        }
    }
}

fn control_url(relay: &Relay) -> String {
    format!("wss://localhost:{}/v1/tunnel/control", relay.device.port())
}

impl Group {
    /// Move the third relay to the second address of Redis, and the device to
    /// that relay.
    async fn third_relay_takes_the_other_way(&mut self) -> GateResult<RedisTlsProxy> {
        let identity = self.fixture.pki.issue_server("other-way-redis");
        let identity = identity.map_err(|_| "second Redis TLS identity")?;
        let tls = load_server_config_from_pem(
            identity.certificate_pem.as_bytes(),
            identity.private_key_pem.as_bytes(),
            None,
        )
        .map_err(|_| "second Redis TLS")?;
        let proxy = RedisTlsProxy::bind(self.redis.second_address()?, tls)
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
        self.fixture.stop_device().await?;
        let binary = self.fixture.relay_binary.clone();
        self.replace_third_relay(&binary).await?;
        self.fixture.client_config.relay_url = control_url(&self.fixture.relays[2]);
        let started = Instant::now();
        while self.fixture.connect_device().await.is_err() {
            require(
                started.elapsed() < PROCESS_BOUND * 2,
                "the device did not join",
            )?;
            sleep(Duration::from_millis(500)).await;
        }
        // The others route to a relay that is back once its peers have seen it.
        let started = Instant::now();
        while self.call(0, "to-the-other-way").await.is_err() {
            require(
                started.elapsed() < PUBLISH_BOUND,
                "no route to the third relay",
            )?;
            sleep(Duration::from_millis(500)).await;
        }
        self.call(2, "on-the-other-way").await?;
        Ok(proxy)
    }

    async fn call(&self, relay: usize, phase: &'static str) -> GateResult {
        let token = &self.fixture.consumer_token;
        self.fixture.canary_at(relay, phase, token, false).await
    }
}

// The sharpest case: Redis runs twice, the third relay still works with the
// old one, and everything else reaches a copy.
scenario!(
    two_live_redis_without_the_commands_have_one_owner,
    |group| {
        let _other_way = group.third_relay_takes_the_other_way().await?;
        let mut copy = group.redis.split().await?;
        copy.start().await?;
        let split = Instant::now();
        let mut served = Duration::ZERO;
        while split.elapsed() < Duration::from_secs(75) {
            if group.call(2, "old-relay").await.is_ok() {
                served = split.elapsed();
            }
            if let Some(session) = second_session(&group.fixture, 1).await {
                let _ = session.stop().await;
                return Err("a relay on the copy took a device without the commands");
            }
            sleep(Duration::from_millis(250)).await;
        }
        eprintln!("two Redis, no command: the old relay served for {served:?}");
        require(!served.is_zero(), "the old relay served no call at all")?;
        group.authority_ends().await
    }
);

// The operator says that nothing reaches the old Redis, and is wrong.
scenario!(two_live_redis_and_a_wrong_word_end_the_old_owner, |group| {
    let _other_way = group.third_relay_takes_the_other_way().await?;
    let mut copy = group.redis.split().await?;
    let mut admin = copy.start().await?;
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
    let (mut old_served, mut new_served) = (Duration::ZERO, None);
    let mut session = None;
    while split.elapsed() < Duration::from_secs(150) {
        if session.is_none() {
            session = second_session(&group.fixture, 1).await;
        }
        let (old, new) = tokio::join!(group.call(2, "old-owner"), group.call(1, "new-owner"));
        if old.is_ok() {
            old_served = split.elapsed();
        }
        if session.is_some() && new.is_ok() && new_served.is_none() {
            new_served = Some(split.elapsed());
        }
        if new_served.is_some_and(|new| split.elapsed() > new + Duration::from_secs(40)) {
            break;
        }
        sleep(Duration::from_millis(100)).await;
    }
    if let Some(session) = session {
        let _ = timeout(PROCESS_BOUND, session.stop()).await;
    }
    eprintln!("two Redis, wrong word: old owner until {old_served:?}, new one from {new_served:?}");
    let new_served = new_served.ok_or("the relays on the copy did not serve")?;
    require(old_served <= new_served, "two relays served one device")
});

// The relay command changes the binding and its transition together. The
// authority replaces the durable state as one file. Neither may tear.
scenario!(the_commands_can_be_cut_off_and_given_again, |group| {
    let old_run = group.fixture.redis_run.clone();
    group.redis.kill();
    let mut admin = group.redis.start().await?;
    let next = redis_run(&mut admin).await?;
    group.authority_ends().await?;

    let relay = group.config();
    let mut rebind = vec!["rebind-redis-run", "--config", &relay];
    rebind.extend(DECLARED);
    let bound = format!(
        "tunnel-catalog:{}:meta:redis_run_id",
        group.fixture.inventory["redis_namespace"]
            .as_str()
            .ok_or("namespace")?
    );
    let continuity = bound.replace("meta:redis_run_id", "meta:continuity");
    let transition = format!("group:{old_run}:{next}:");
    let mut moved_at = None;
    for delay in (0..400).step_by(20) {
        cut_off(&group.fixture.relay_binary, &rebind, delay).await?;
        let (run, proof): (String, Option<String>) = redis::cmd("MGET")
            .arg(&bound)
            .arg(&continuity)
            .query_async(&mut admin)
            .await
            .map_err(|_| "read the run that is bound")?;
        require(
            (run == old_run && proof.is_none())
                || (run == next
                    && proof
                        .as_deref()
                        .and_then(|s| s.strip_prefix(&transition))
                        .is_some_and(|floor| floor.parse::<u64>().is_ok())),
            "the run and restart record were not written together",
        )?;
        require(moved_at.is_none() || run == next, "the binding went back")?;
        if run == next && moved_at.is_none() {
            moved_at = Some(delay);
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
    eprintln!("cut off: bound after {moved_at:?} ms, approved after {approved_at:?} ms");
    // Whole by now, or done by this one; then refused, with nothing changed.
    let _ = operate(&group.fixture.authority_binary, &approve)?;
    let approved = group.fixture.state()?;
    require(approved == expected, "the repeated approval did not take")?;
    require(
        !operate(&group.fixture.authority_binary, &approve)?.0
            && group.fixture.state()? == approved,
        "a second approval was not harmless",
    )?;

    group.fixture.redis_run = next;
    group.fixture.start_authority().await?;
    group
        .serves_within("after-cut-off-commands", Duration::from_secs(90))
        .await?;
    // Also beside a group that serves.
    let (done, said) = operate(&group.fixture.relay_binary, &rebind)?;
    require(done && said.contains("nothing changed"), "a late repeat")?;
    require(
        group.is_answered("after-a-late-repeat").await,
        "a late repeat stopped the group",
    )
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
