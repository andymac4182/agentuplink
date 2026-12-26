//! M6-C950: Redis restarts under a group of three real relays and the real
//! authority. The group stays out until the operator says, once for the relays
//! and once for the authority, that Redis came back in place.
//!
//! Each test owns a `redis-server` of its own on a loopback port, started and
//! ended here: `TUNNEL_REDIS_SERVER_BIN`, or the one on the path.

use super::*;
use std::process::{Child, Command, Stdio};

const DECLARED: [&str; 2] = ["--redis-restarted-in-place", "--old-redis-unreachable"];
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
                "bind 127.0.0.1\nport {}\ndir {path}\nsave \"\"\nappendonly yes\nappendfsync always\nno-appendfsync-on-rewrite no\nmaxmemory-policy noeviction\nuser {username} on >{password} ~tunnel-catalog:{namespace}:membership:operator:* +ping +info +eval +hget +hlen +hset +expire\n",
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

    async fn start(&mut self) -> GateResult<redis::aio::MultiplexedConnection> {
        let binary = env::var_os("TUNNEL_REDIS_SERVER_BIN").unwrap_or("redis-server".into());
        let child = Command::new(binary)
            .arg(self.directory.path().join("redis.conf"))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "start redis-server")?;
        self.process = Some(child);
        reconnect_admin(&self.url()).await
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
        let _ = process.shutdown(Duration::from_millis(100)).await;
        require(!status.success(), "the authority ended as if all was well")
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

    /// Whether the relays' output holds this, one answer for each relay.
    fn relays_said(&self, words: &str) -> Vec<bool> {
        let processes = self.fixture.relay_processes.iter();
        processes
            .map(|relay| String::from_utf8_lossy(&relay.stderr()).contains(words))
            .collect()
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
    if outcome.is_err() {
        for relay in &group.fixture.relay_processes {
            let text = String::from_utf8_lossy(&relay.stderr()).into_owned();
            let from = text.len().saturating_sub(1500);
            eprintln!("relay: {}", text.get(from..).unwrap_or(&text));
        }
    }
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
        if !status.is_ok_and(|status| status.success() || expected) {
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
    for some in [&[][..], &DECLARED[..1], &DECLARED[1..]] {
        require(!group.rebind(some)?.0, "rebound without both declarations")?;
        require(
            !group.approve(&next, some)?.0,
            "approved without both declarations",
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
    require(
        group.relays_said("AUTHORITY_UNAVAILABLE").len() == 3,
        "a relay process is missing",
    )?;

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
