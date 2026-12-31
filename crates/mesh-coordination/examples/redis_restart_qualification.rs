use std::{
    collections::BTreeMap,
    fs,
    net::{SocketAddr, TcpListener},
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use mesh_test_support::{
    qualification::{
        Counts, FixtureState, Load, RunMetadata, Scenario, ScenarioContext, ScenarioDescriptor,
        Verdict, run_scenario,
    },
    redis_process::RedisProcess,
    resp::parse_command,
};
use meshmallow_coordination::{
    AcquireOutcome, AdvertisementAcquireOutcome, HolderAdvertisements, Lease, LeaseBackend,
    LeaseKey, LeaseToken, MutationOutcome, OperationCertainty, PublishedOutcome, PublishedValue,
    redis::RedisBackend,
};
use redis_transport::{
    ConnectConfig, Dial, Error as TransportError, Factory, Fresh, Login, Owner, OwnerConfig,
    Request, SharedConfig, Value, Verify, share_verified,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener as TokioTcpListener, TcpStream as TokioTcpStream},
    sync::watch,
    task::JoinHandle,
    time::{Instant as TokioInstant, sleep, timeout, timeout_at},
};
use uuid::Uuid;

const LEASE_TTL: Duration = Duration::from_secs(20);
const RESULT_TTL: Duration = Duration::from_secs(10);
const ADVERTISEMENT_TTL: Duration = Duration::from_secs(30);
const BACKEND_TIMEOUT: Duration = Duration::from_secs(2);
const LATE_BACKEND_TIMEOUT: Duration = Duration::from_secs(34);
const MAX_PROXY_COMMAND_BYTES: usize = 128 * 1024;
const OLD_PUBLICATION: &[u8] = b"synthetic-pre-restart-publication";
const REPLACEMENT_PUBLICATION: &[u8] = b"synthetic-successor-publication";

fn main() {
    let args = match Args::parse() {
        Ok(args) => args,
        Err(error) => {
            eprintln!("{error}");
            std::process::exit(2);
        }
    };
    if args.case != "redis-restart" {
        eprintln!("unknown scenario: {}", args.case);
        std::process::exit(2);
    }

    let redis_available = RedisProcess::available();
    let loopback_available = args.loopback_available && loopback_probe();
    let mut fixture_states = vec![if redis_available {
        FixtureState::available("redis_server")
    } else {
        FixtureState::unavailable("redis_server", "redis-server is not available on PATH")
    }];
    fixture_states.push(if cfg!(unix) {
        FixtureState::available("scenario_process_group")
    } else {
        FixtureState::unavailable(
            "scenario_process_group",
            "Redis child cleanup requires a POSIX process group",
        )
    });
    fixture_states.push(if loopback_available {
        FixtureState::available("loopback_tcp")
    } else {
        FixtureState::unavailable("loopback_tcp", "loopback TCP is unavailable or disabled")
    });

    let metadata = RunMetadata {
        seed: args.seed,
        revision: args.revision,
        toolchain: args.toolchain,
        features: args.features,
        environment: BTreeMap::from([
            ("os".to_owned(), std::env::consts::OS.to_owned()),
            ("arch".to_owned(), std::env::consts::ARCH.to_owned()),
            (
                "ci".to_owned(),
                std::env::var("CI").unwrap_or_else(|_| "false".to_owned()),
            ),
        ]),
    };
    let mut scenario = RedisRestartScenario::new();
    let mut record = run_scenario(&mut scenario, &metadata, &fixture_states, &args.scratch_dir);
    for (name, value) in scenario.observations {
        record
            .environment
            .insert(format!("observation.{name}"), value);
    }
    println!("{}", record.to_json_line());
    if record.verdict == Verdict::Failed {
        std::process::exit(1);
    }
}

struct Args {
    case: String,
    seed: u64,
    revision: String,
    toolchain: String,
    features: Vec<String>,
    scratch_dir: PathBuf,
    loopback_available: bool,
}

impl Args {
    fn parse() -> Result<Self, String> {
        let mut case = None;
        let mut seed = 1;
        let mut revision = "unknown".to_owned();
        let mut toolchain = "unknown".to_owned();
        let mut features = Vec::new();
        let mut scratch_dir = None;
        let mut loopback_available = true;
        let mut args = std::env::args().skip(1);
        while let Some(arg) = args.next() {
            let value = |args: &mut std::iter::Skip<std::env::Args>, name: &str| {
                args.next()
                    .ok_or_else(|| format!("missing value for {name}"))
            };
            match arg.as_str() {
                "--case" => case = Some(value(&mut args, "--case")?),
                "--seed" => {
                    seed = value(&mut args, "--seed")?
                        .parse()
                        .map_err(|_| "--seed must be an unsigned integer".to_owned())?;
                }
                "--revision" => revision = value(&mut args, "--revision")?,
                "--toolchain" => toolchain = value(&mut args, "--toolchain")?,
                "--features" => {
                    features = value(&mut args, "--features")?
                        .split(',')
                        .filter(|feature| !feature.is_empty())
                        .map(str::to_owned)
                        .collect();
                }
                "--scratch-dir" => scratch_dir = Some(value(&mut args, "--scratch-dir")?.into()),
                "--loopback-unavailable" => loopback_available = false,
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(Self {
            case: case.ok_or_else(|| "--case is required".to_owned())?,
            seed,
            revision,
            toolchain,
            features,
            scratch_dir: scratch_dir.ok_or_else(|| "--scratch-dir is required".to_owned())?,
            loopback_available,
        })
    }
}

fn loopback_probe() -> bool {
    TcpListener::bind("127.0.0.1:0").is_ok()
}

struct RedisRestartScenario {
    primary: Option<RedisProcess>,
    lost_history: Option<RedisProcess>,
    proxy: Option<ReplyProxy>,
    late_publish: Option<JoinHandle<Result<MutationOutcome, String>>>,
    observations: BTreeMap<String, String>,
    checks: Vec<(String, bool)>,
    cleanup: BTreeMap<String, bool>,
}

impl RedisRestartScenario {
    fn new() -> Self {
        Self {
            primary: None,
            lost_history: None,
            proxy: None,
            late_publish: None,
            observations: BTreeMap::new(),
            checks: Vec::new(),
            cleanup: BTreeMap::new(),
        }
    }

    fn observe(&mut self, name: &str, value: impl ToString) {
        self.observations.insert(name.to_owned(), value.to_string());
    }

    fn require(&mut self, name: &str, passed: bool) -> Result<(), String> {
        self.checks.push((name.to_owned(), passed));
        if passed {
            Ok(())
        } else {
            Err(format!("qualification assertion failed: {name}"))
        }
    }

    fn primary(&self) -> Result<&RedisProcess, String> {
        self.primary
            .as_ref()
            .ok_or_else(|| "persistent Redis fixture was not started".to_owned())
    }

    async fn execute(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let started = Instant::now();
        let namespace = format!("mesh-qualify-{}-{}", context.seed, Uuid::new_v4().simple());
        let key = LeaseKey::new(&namespace, "restart-lease-object")
            .map_err(|error| format!("synthetic lease key: {error}"))?;
        let ad_object = LeaseKey::new(&namespace, "restart-advertisement-object")
            .map_err(|error| format!("synthetic advertisement key: {error}"))?;
        let address_before = self.primary()?.address();
        let owned_pid_before = self.primary()?.pid();
        let identity_before = redis_identity(address_before).await?;
        self.require(
            "fixture_identity_matches_owned_redis_child",
            owned_pid_before == Some(identity_before.process_id),
        )?;
        self.observe("redis_pid_before", identity_before.process_id);
        self.observe("redis_run_id_before", &identity_before.run_id);

        let authority_key = format!("{namespace}:authority-id").into_bytes();
        let authority_value = format!("authority-{}", Uuid::new_v4()).into_bytes();
        set_authority_marker(address_before, &authority_key, &authority_value).await?;

        let owner_before = backend(
            address_before,
            BACKEND_TIMEOUT,
            &authority_key,
            &authority_value,
        )
        .await?;
        let observer_before = backend(
            address_before,
            BACKEND_TIMEOUT,
            &authority_key,
            &authority_value,
        )
        .await?;
        let old_lease = match owner_before
            .acquire(&key, LeaseToken::new(), LEASE_TTL)
            .await
            .map_err(|error| format!("initial lease acquisition: {error:?}"))?
        {
            AcquireOutcome::Acquired(lease) => lease,
            AcquireOutcome::Busy(_) => return Err("isolated lease key was already owned".into()),
        };
        let holder_before = observer_before
            .holder_advertisement(&key)
            .await
            .map_err(|error| format!("initial holder observation: {error:?}"))?
            .ok_or_else(|| "initially acquired lease was not advertised".to_owned())?;
        self.require(
            "captured_holder_matches_initial_owner",
            holder_before.token == old_lease.token
                && holder_before.generation == old_lease.generation,
        )?;
        self.observe("lease_generation_before_restart", old_lease.generation);
        self.observe(
            "lease_ttl_before_restart_ms",
            holder_before.expires_in.as_millis(),
        );

        let holder_id = LeaseToken::new();
        let ads_before = HolderAdvertisements::new(std::sync::Arc::new(owner_before.clone()));
        let old_advertisement = match ads_before
            .advertise(&ad_object, holder_id, ADVERTISEMENT_TTL)
            .await
            .map_err(|error| format!("initial holder advertisement: {error:?}"))?
        {
            AdvertisementAcquireOutcome::Created(lease) => lease,
            AdvertisementAcquireOutcome::AlreadyActive(_) => {
                return Err("isolated advertisement identity was already active".into());
            }
        };
        let advertisement_before = ads_before
            .read(&ad_object, holder_id)
            .await
            .map_err(|error| format!("initial advertisement observation: {error:?}"))?
            .ok_or_else(|| "new advertisement was not observable".to_owned())?;
        self.observe(
            "advertisement_ttl_before_restart_ms",
            advertisement_before.expires_in.as_millis(),
        );

        let proxy_listener = TokioTcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| format!("reply proxy listener: {error}"))?;
        let proxy_address = proxy_listener
            .local_addr()
            .map_err(|error| format!("reply proxy address: {error}"))?;
        let (ready_sender, ready_receiver) = tokio::sync::oneshot::channel();
        let (release_sender, release_receiver) = tokio::sync::oneshot::channel();
        let redis_address = address_before;
        let (phase, last_phase) = watch::channel(("listening", 0));
        let task = tokio::spawn(async move {
            let captured = capture_one_reply(proxy_listener, redis_address, &phase).await;
            match captured {
                Ok((mut client, reply)) => {
                    let _ = ready_sender.send(Ok(()));
                    if release_receiver.await.is_err() {
                        return Err("held Redis reply gate was dropped".to_owned());
                    }
                    client
                        .write_all(&reply)
                        .await
                        .map_err(|error| format!("deliver delayed Redis reply: {error}"))
                }
                Err(error) => {
                    let _ = ready_sender.send(Err(error.clone()));
                    Err(error)
                }
            }
        });
        self.proxy = Some(ReplyProxy {
            release: Some(release_sender),
            task: Some(task),
        });

        let late_owner = managed_owner(
            proxy_address,
            LATE_BACKEND_TIMEOUT,
            &authority_key,
            &authority_value,
        );
        let late_backend =
            RedisBackend::with_managed_owner(late_owner.clone()).with_timeout(LATE_BACKEND_TIMEOUT);
        let late_lease = old_lease.clone();
        self.late_publish = Some(tokio::spawn(async move {
            late_backend
                .publish(
                    &late_lease,
                    PublishedOutcome::Success(Bytes::from_static(OLD_PUBLICATION)),
                    RESULT_TTL,
                )
                .await
                .map_err(|error| format!("late pre-restart publish: {error:?}"))
        }));
        match timeout(BACKEND_TIMEOUT, ready_receiver).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(error))) => return Err(error),
            Ok(Err(_)) => return Err("reply proxy ended before it held the Redis response".into()),
            Err(_) => {
                let (stage, bytes) = *last_phase.borrow();
                let diagnostics = late_owner.diagnostics().snapshot();
                return Err(format!(
                    "pre-restart publish did not reach Redis before its deadline (proxy: {stage}, {bytes} bytes, managed connections: {}, active: {}, in flight: {})",
                    late_owner.stats().connections,
                    diagnostics.active_requests.current,
                    diagnostics.in_flight_batches.current,
                ));
            }
        }

        let publication_before = observer_before
            .read_published(&key)
            .await
            .map_err(|error| format!("pre-restart publication observation: {error:?}"))?
            .ok_or_else(|| "pre-restart publication was not visible".to_owned())?;
        self.require(
            "pre_restart_publication_matches_old_owner",
            publication_matches(&publication_before, &old_lease, OLD_PUBLICATION),
        )?;
        self.observe(
            "publication_ttl_before_restart_ms",
            publication_before.expires_in.as_millis(),
        );

        let restart = self
            .primary
            .as_mut()
            .ok_or_else(|| "persistent Redis fixture was not started".to_owned())?
            .restart()
            .map_err(|error| format!("restart owned persistence-enabled Redis: {error}"))?;
        let address_after = self.primary()?.address();
        let identity_after = redis_identity(address_after).await?;
        self.require(
            "actual_redis_process_restart_changed_pid_and_run_id",
            restart.pid_before != restart.pid_after
                && restart.pid_after == identity_after.process_id
                && identity_before.run_id != identity_after.run_id,
        )?;
        self.observe("redis_pid_after", identity_after.process_id);
        self.observe("redis_run_id_after", &identity_after.run_id);
        self.observe("redis_run_id_changed", true);
        self.observe("restart_outage_ms", restart.outage.as_millis());

        let reconnect_started = Instant::now();
        let owner_after = backend(
            address_after,
            BACKEND_TIMEOUT,
            &authority_key,
            &authority_value,
        )
        .await?;
        let observer_after = backend(
            address_after,
            BACKEND_TIMEOUT,
            &authority_key,
            &authority_value,
        )
        .await?;
        let contender_after = backend(
            address_after,
            BACKEND_TIMEOUT,
            &authority_key,
            &authority_value,
        )
        .await?;
        let holder_after = observer_after
            .holder_advertisement(&key)
            .await
            .map_err(|error| format!("first post-restart holder read: {error:?}"))?
            .ok_or_else(|| "outstanding lease did not survive the Redis restart".to_owned())?;
        self.observe(
            "reconnect_recovery_latency_ms",
            reconnect_started.elapsed().as_millis(),
        );
        self.observe("independent_reconnected_clients", 3);
        self.require(
            "reconnected_clients_observe_same_outstanding_owner",
            holder_after.token == old_lease.token
                && holder_after.generation == old_lease.generation
                && holder_after.expires_in < holder_before.expires_in,
        )?;
        self.observe(
            "lease_ttl_after_restart_ms",
            holder_after.expires_in.as_millis(),
        );

        let advertisement_after =
            HolderAdvertisements::new(std::sync::Arc::new(observer_after.clone()))
                .read(&ad_object, holder_id)
                .await
                .map_err(|error| format!("post-restart advertisement read: {error:?}"))?
                .ok_or_else(|| {
                    "holder advertisement did not survive the Redis restart".to_owned()
                })?;
        self.require(
            "advertisement_survives_restart_with_decreased_ttl",
            advertisement_after.token == old_advertisement.token
                && advertisement_after.generation == old_advertisement.generation
                && advertisement_after.expires_in < advertisement_before.expires_in,
        )?;
        self.observe(
            "advertisement_ttl_after_restart_ms",
            advertisement_after.expires_in.as_millis(),
        );

        let publication_after = observer_after
            .read_published(&key)
            .await
            .map_err(|error| format!("post-restart publication read: {error:?}"))?
            .ok_or_else(|| "published result did not survive the Redis restart".to_owned())?;
        self.require(
            "published_result_survives_restart_with_decreased_ttl",
            publication_matches(&publication_after, &old_lease, OLD_PUBLICATION)
                && publication_after.expires_in < publication_before.expires_in,
        )?;
        self.observe(
            "publication_ttl_after_restart_ms",
            publication_after.expires_in.as_millis(),
        );

        let busy = contender_after
            .acquire(&key, LeaseToken::new(), Duration::from_secs(1))
            .await
            .map_err(|error| format!("post-restart contender read: {error:?}"))?;
        self.require(
            "new_acquire_is_refused_while_persisted_owner_is_active",
            matches!(busy, AcquireOutcome::Busy(holder)
                if holder.token == old_lease.token && holder.generation == old_lease.generation),
        )?;

        let control_dir = context.scratch_dir.join("lost-history-control");
        self.lost_history = Some(
            RedisProcess::start_persistent(&control_dir)
                .map_err(|error| format!("start separate lost-history Redis control: {error}"))?,
        );
        let control_port = self
            .lost_history
            .as_ref()
            .ok_or_else(|| "lost-history control was not started".to_owned())?
            .address()
            .port();
        fs::write(
            context.scratch_dir.join("redis-control.port"),
            control_port.to_string(),
        )
        .map_err(|error| format!("record control Redis port for supervisor cleanup: {error}"))?;
        let control_address = self
            .lost_history
            .as_ref()
            .ok_or_else(|| "lost-history control was not started".to_owned())?
            .address();
        let control = backend(
            control_address,
            BACKEND_TIMEOUT,
            &authority_key,
            &authority_value,
        )
        .await?;
        let known_owner_still_active = observer_after
            .holder_advertisement(&key)
            .await
            .map_err(|error| format!("confirm primary before lost-history stop: {error:?}"))?
            .is_some_and(|holder| {
                holder.token == old_lease.token && holder.generation == old_lease.generation
            });
        let control_holder_refused = control
            .holder_advertisement(&key)
            .await
            .is_err_and(|error| error.certainty == OperationCertainty::NotApplied);
        let control_publication_refused = control
            .read_published(&key)
            .await
            .is_err_and(|error| error.certainty == OperationCertainty::NotApplied);
        self.require(
            "lost_history_authority_is_refused_before_coordination_scripts",
            known_owner_still_active && control_holder_refused && control_publication_refused,
        )?;
        self.observe(
            "lost_history_control",
            "safe_stop_before_acquire_or_publish",
        );
        self.observe("lost_history_control_mutations", 0);

        let ads_after = HolderAdvertisements::new(Arc::new(owner_after.clone()));
        self.require(
            "valid_predecessor_advertisement_withdrawal_applies",
            ads_after
                .withdraw(&old_advertisement)
                .await
                .map_err(|error| format!("withdraw persisted advertisement: {error:?}"))?
                == MutationOutcome::Applied,
        )?;
        let replacement_advertisement = match ads_after
            .advertise(&ad_object, holder_id, ADVERTISEMENT_TTL)
            .await
            .map_err(|error| format!("create successor advertisement: {error:?}"))?
        {
            AdvertisementAcquireOutcome::Created(lease) => lease,
            AdvertisementAcquireOutcome::AlreadyActive(_) => {
                return Err("withdrawn advertisement unexpectedly remained active".into());
            }
        };
        self.require(
            "replacement_advertisement_has_newer_generation",
            replacement_advertisement.generation > old_advertisement.generation,
        )?;
        self.require(
            "stale_advertisement_withdrawal_is_refused",
            ads_after
                .withdraw(&old_advertisement)
                .await
                .map_err(|error| format!("stale advertisement withdrawal: {error:?}"))?
                == MutationOutcome::NotOwner,
        )?;
        let surviving_advertisement = ads_after
            .read(&ad_object, holder_id)
            .await
            .map_err(|error| format!("successor advertisement read: {error:?}"))?
            .ok_or_else(|| "stale withdrawal removed the successor advertisement".to_owned())?;
        self.require(
            "successor_advertisement_remains_after_stale_withdrawal",
            surviving_advertisement.token == replacement_advertisement.token
                && surviving_advertisement.generation == replacement_advertisement.generation,
        )?;
        self.observe(
            "advertisement_generation_before_restart",
            old_advertisement.generation,
        );
        self.observe(
            "advertisement_generation_after_replacement",
            replacement_advertisement.generation,
        );

        let result_expiry_deadline = TokioInstant::now() + context.remaining();
        wait_for_publication_expiry(&observer_after, &key, result_expiry_deadline).await?;
        let lease_during_result_expiry = observer_after
            .holder_advertisement(&key)
            .await
            .map_err(|error| format!("lease observation after result expiry: {error:?}"))?;
        self.require(
            "published_result_expires_while_original_lease_is_still_active",
            lease_during_result_expiry.is_some_and(|holder| {
                holder.token == old_lease.token && holder.generation == old_lease.generation
            }),
        )?;
        self.observe("published_result_expired_independently", true);

        let lease_expiry_deadline = TokioInstant::now() + context.remaining();
        wait_for_lease_expiry(&observer_after, &key, lease_expiry_deadline).await?;
        self.require(
            "original_lease_expires_after_its_recorded_ttl",
            observer_after
                .holder_advertisement(&key)
                .await
                .map_err(|error| format!("expired lease observation: {error:?}"))?
                .is_none(),
        )?;
        self.observe("original_lease_expired", true);

        let replacement = match contender_after
            .acquire(&key, LeaseToken::new(), Duration::from_secs(8))
            .await
            .map_err(|error| format!("successor lease acquisition: {error:?}"))?
        {
            AcquireOutcome::Acquired(lease) => lease,
            AcquireOutcome::Busy(_) => return Err("expired owner still blocked successor".into()),
        };
        self.require(
            "replacement_lease_generation_is_strictly_newer",
            replacement.generation > old_lease.generation,
        )?;
        self.observe("lease_generation_after_expiry", replacement.generation);
        self.require(
            "successor_publication_applies",
            contender_after
                .publish(
                    &replacement,
                    PublishedOutcome::Success(Bytes::from_static(REPLACEMENT_PUBLICATION)),
                    Duration::from_secs(8),
                )
                .await
                .map_err(|error| format!("successor publication: {error:?}"))?
                == MutationOutcome::Applied,
        )?;

        self.finish_reply_and_publication().await?;
        self.require(
            "stale_owner_renew_is_refused",
            owner_after
                .renew(&old_lease, Duration::from_secs(2))
                .await
                .map_err(|error| format!("stale renew: {error:?}"))?
                == MutationOutcome::NotOwner,
        )?;
        self.require(
            "stale_owner_release_is_refused",
            owner_after
                .release(&old_lease)
                .await
                .map_err(|error| format!("stale release: {error:?}"))?
                == MutationOutcome::NotOwner,
        )?;
        self.require(
            "stale_owner_publish_is_refused",
            owner_after
                .publish(
                    &old_lease,
                    PublishedOutcome::Success(Bytes::from_static(b"synthetic-stale-write")),
                    Duration::from_secs(2),
                )
                .await
                .map_err(|error| format!("stale publish: {error:?}"))?
                == MutationOutcome::NotOwner,
        )?;
        self.require(
            "stale_owner_complete_is_refused",
            owner_after
                .complete(
                    &old_lease,
                    PublishedOutcome::Success(Bytes::from_static(b"synthetic-stale-complete")),
                    Duration::from_secs(2),
                )
                .await
                .map_err(|error| format!("stale complete: {error:?}"))?
                == MutationOutcome::NotOwner,
        )?;
        let final_holder = observer_after
            .holder_advertisement(&key)
            .await
            .map_err(|error| format!("final successor holder read: {error:?}"))?
            .ok_or_else(|| "successor lease disappeared after stale-owner checks".to_owned())?;
        let final_publication = observer_after
            .read_published(&key)
            .await
            .map_err(|error| format!("final successor publication read: {error:?}"))?
            .ok_or_else(|| {
                "successor publication was missing after stale-owner checks".to_owned()
            })?;
        self.require(
            "stale_actions_and_late_reply_preserve_successor_work",
            final_holder.token == replacement.token
                && final_holder.generation == replacement.generation
                && publication_matches(&final_publication, &replacement, REPLACEMENT_PUBLICATION),
        )?;
        self.observe(
            "late_pre_restart_response",
            "applied_after_successor_publication",
        );
        self.observe("successor_publication_preserved", true);

        Ok(Load {
            offered: self.checks.len() as u64,
            completed: self.checks.len() as u64,
            concurrency: 3,
            duration_ms: started.elapsed().as_millis().min(u64::MAX as u128) as u64,
        })
    }

    async fn finish_reply_and_publication(&mut self) -> Result<(), String> {
        if let Some(mut proxy) = self.proxy.take() {
            proxy.release_and_join().await?;
            self.cleanup
                .insert("late_reply_proxy_joined".to_owned(), true);
        }
        let late = self
            .late_publish
            .take()
            .ok_or_else(|| "late pre-restart publication task was not started".to_owned())?;
        let outcome = timeout(Duration::from_secs(2), late)
            .await
            .map_err(|_| "late pre-restart publication task timed out".to_owned())?
            .map_err(|error| format!("late publication task failed: {error}"))??;
        let applied = outcome == MutationOutcome::Applied;
        self.require("late_pre_restart_publish_reply_is_delivered", applied)?;
        self.cleanup
            .insert("late_publish_task_joined".to_owned(), true);
        Ok(())
    }

    async fn finish_pending(&mut self) {
        if let Some(mut proxy) = self.proxy.take() {
            let joined = proxy.release_and_join().await.is_ok();
            self.cleanup
                .insert("late_reply_proxy_joined".to_owned(), joined);
        }
        if let Some(late) = self.late_publish.take() {
            let joined = matches!(timeout(Duration::from_secs(2), late).await, Ok(Ok(_)));
            self.cleanup
                .insert("late_publish_task_joined".to_owned(), joined);
        }
    }
}

impl Scenario for RedisRestartScenario {
    fn descriptor(&self) -> ScenarioDescriptor {
        ScenarioDescriptor::new(
            "redis-restart",
            Duration::from_secs(35),
            "coordination_operations",
        )
        .requires("redis_server")
        .requires("scenario_process_group")
        .requires("loopback_tcp")
    }

    fn setup(&mut self, context: &ScenarioContext) -> Result<(), String> {
        let data_dir = context.scratch_dir.join("persistent-primary");
        self.primary = Some(
            RedisProcess::start_persistent(&data_dir)
                .map_err(|error| format!("start owned AOF Redis fixture: {error}"))?,
        );
        let port = self
            .primary
            .as_ref()
            .ok_or_else(|| "persistent Redis fixture was not started".to_owned())?
            .address()
            .port();
        fs::write(
            context.scratch_dir.join("redis-primary.port"),
            port.to_string(),
        )
        .map_err(|error| format!("record owned Redis port for supervisor cleanup: {error}"))?;
        Ok(())
    }

    fn run(&mut self, context: &ScenarioContext) -> Result<Load, String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| format!("create scenario runtime: {error}"))?;
        let result = runtime.block_on(self.execute(context));
        runtime.block_on(self.finish_pending());
        result
    }

    fn check(&mut self, _context: &ScenarioContext, _load: &Load) -> Result<Counts, String> {
        let failures = self.checks.iter().filter(|(_, passed)| !passed).count() as u64;
        Ok(Counts {
            successes: self.checks.len() as u64 - failures,
            failures,
        })
    }

    fn teardown(&mut self, _context: &ScenarioContext) -> Result<(), String> {
        let primary_address = self.primary.as_ref().map(RedisProcess::address);
        let control_address = self.lost_history.as_ref().map(RedisProcess::address);
        let primary_stopped = self
            .primary
            .as_mut()
            .is_none_or(|redis| redis.stop().is_ok());
        let control_stopped = self
            .lost_history
            .as_mut()
            .is_none_or(|redis| redis.stop().is_ok());
        let primary_reusable = primary_address.is_none_or(port_reusable);
        let control_reusable = control_address.is_none_or(port_reusable);
        self.cleanup
            .insert("primary_process_reaped".to_owned(), primary_stopped);
        self.cleanup
            .insert("control_process_reaped".to_owned(), control_stopped);
        self.cleanup
            .insert("primary_port_reusable".to_owned(), primary_reusable);
        self.cleanup
            .insert("control_port_reusable".to_owned(), control_reusable);
        if primary_stopped && control_stopped && primary_reusable && control_reusable {
            Ok(())
        } else {
            Err("one or more owned Redis processes or loopback ports survived teardown".into())
        }
    }

    fn cleanup_checks(&self) -> BTreeMap<String, bool> {
        self.cleanup.clone()
    }
}

struct ReplyProxy {
    release: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<(), String>>>,
}

impl ReplyProxy {
    async fn release_and_join(&mut self) -> Result<(), String> {
        if let Some(release) = self.release.take() {
            let _ = release.send(());
        }
        let Some(mut task) = self.task.take() else {
            return Ok(());
        };
        match timeout(Duration::from_secs(2), &mut task).await {
            Ok(Ok(result)) => result,
            Ok(Err(error)) => Err(format!("reply proxy task failed: {error}")),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err("reply proxy did not stop before teardown".into())
            }
        }
    }
}

async fn backend(
    address: SocketAddr,
    operation_timeout: Duration,
    authority_key: &[u8],
    authority_value: &[u8],
) -> Result<RedisBackend, String> {
    let owner = managed_owner(address, operation_timeout, authority_key, authority_value);
    Ok(RedisBackend::with_managed_owner(owner).with_timeout(operation_timeout))
}

fn managed_owner(
    address: SocketAddr,
    operation_timeout: Duration,
    authority_key: &[u8],
    authority_value: &[u8],
) -> Owner {
    let factory = Arc::new(Factory::new(
        LocalRedisDialer { address },
        Login::default(),
        PinnedAuthority {
            key: authority_key.to_vec(),
            expected: authority_value.to_vec(),
        },
        ConnectConfig::default(),
    ));
    // The delayed-reply fixture must keep its lane open for the same
    // deadline as the operation whose response the proxy is holding.
    Owner::new(
        factory,
        OwnerConfig {
            shared: SharedConfig {
                silence: operation_timeout,
                ..SharedConfig::default()
            },
            ..OwnerConfig::default()
        },
    )
}

struct LocalRedisDialer {
    address: SocketAddr,
}

impl Dial for LocalRedisDialer {
    type Stream = TokioTcpStream;

    async fn dial(&self, deadline: TokioInstant) -> Result<Self::Stream, TransportError> {
        timeout_at(deadline, TokioTcpStream::connect(self.address))
            .await
            .map_err(|_| TransportError::refused("disposable Redis dial deadline elapsed"))?
            .map_err(|_| TransportError::refused("disposable Redis dial failed"))
    }
}

struct PinnedAuthority {
    key: Vec<u8>,
    expected: Vec<u8>,
}

impl Verify for PinnedAuthority {
    type Identity = Vec<u8>;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<Self::Identity, TransportError> {
        let reply = connection.run(Request::new("GET").arg(&self.key)).await?;
        match reply.value() {
            Value::Bulk(identity) if identity == self.expected.as_slice() => {
                Ok(self.expected.clone())
            }
            _ => Err(TransportError::refused("Redis authority continuity failed")),
        }
    }
}

async fn set_authority_marker(address: SocketAddr, key: &[u8], value: &[u8]) -> Result<(), String> {
    let stream = timeout(Duration::from_secs(2), TokioTcpStream::connect(address))
        .await
        .map_err(|_| "Redis authority marker deadline elapsed".to_owned())?
        .map_err(|error| format!("connect to disposable Redis for authority marker: {error}"))?;
    let shared = share_verified(stream, SharedConfig::default());
    let reply = shared
        .run(
            Request::new("SET").arg(key).arg(value),
            TokioInstant::now() + Duration::from_secs(2),
        )
        .await
        .map_err(|error| format!("write disposable authority marker: {error}"))?;
    if matches!(reply.value(), Value::Status(b"OK")) {
        Ok(())
    } else {
        Err("disposable Redis did not accept its authority marker".into())
    }
}

struct RedisIdentity {
    process_id: u32,
    run_id: String,
}

async fn redis_identity(address: SocketAddr) -> Result<RedisIdentity, String> {
    let stream = timeout(Duration::from_secs(2), TokioTcpStream::connect(address))
        .await
        .map_err(|_| "Redis identity connection deadline elapsed".to_owned())?
        .map_err(|error| format!("connect for Redis identity: {error}"))?;
    let shared = share_verified(stream, SharedConfig::default());
    let response = shared
        .run(
            Request::new("INFO").arg("server"),
            TokioInstant::now() + Duration::from_secs(2),
        )
        .await
        .map_err(|error| format!("read Redis process identity: {error}"))?;
    let Value::Bulk(info) = response.value() else {
        return Err("Redis INFO server did not return a bulk response".into());
    };
    let info = std::str::from_utf8(info).map_err(|_| "Redis INFO server was not UTF-8")?;
    let process_id = info_field(info, "process_id:")?
        .parse::<u32>()
        .map_err(|_| "Redis process_id was invalid")?;
    let run_id = info_field(info, "run_id:")?.to_owned();
    if run_id.len() != 40 || !run_id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Redis run_id was invalid".into());
    }
    Ok(RedisIdentity { process_id, run_id })
}

fn info_field<'a>(info: &'a str, name: &str) -> Result<&'a str, String> {
    let mut values = info.lines().filter_map(|line| line.strip_prefix(name));
    let value = values
        .next()
        .ok_or_else(|| format!("Redis INFO field {name} was absent"))?;
    if values.next().is_some() {
        return Err(format!("Redis INFO field {name} was duplicated"));
    }
    Ok(value)
}

fn publication_matches(value: &PublishedValue, lease: &Lease, expected: &[u8]) -> bool {
    value.token == lease.token
        && value.generation == lease.generation
        && matches!(&value.outcome, PublishedOutcome::Success(payload) if payload.as_ref() == expected)
}

async fn wait_for_publication_expiry(
    backend: &RedisBackend,
    key: &LeaseKey,
    deadline: TokioInstant,
) -> Result<(), String> {
    loop {
        if backend
            .read_published(key)
            .await
            .map_err(|error| format!("observe result expiry: {error:?}"))?
            .is_none()
        {
            return Ok(());
        }
        if TokioInstant::now() >= deadline {
            return Err("published result did not expire before the scenario deadline".into());
        }
        sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_lease_expiry(
    backend: &RedisBackend,
    key: &LeaseKey,
    deadline: TokioInstant,
) -> Result<(), String> {
    loop {
        if backend
            .holder_advertisement(key)
            .await
            .map_err(|error| format!("observe lease expiry: {error:?}"))?
            .is_none()
        {
            return Ok(());
        }
        if TokioInstant::now() >= deadline {
            return Err("persisted lease did not expire before the scenario deadline".into());
        }
        sleep(Duration::from_millis(20)).await;
    }
}

async fn capture_one_reply(
    listener: TokioTcpListener,
    redis_address: SocketAddr,
    phase: &watch::Sender<(&'static str, usize)>,
) -> Result<(TokioTcpStream, Vec<u8>), String> {
    let (mut client, _) = timeout(Duration::from_secs(2), listener.accept())
        .await
        .map_err(|_| "late reply proxy did not receive the client".to_owned())?
        .map_err(|error| format!("accept late reply client: {error}"))?;
    phase.send_replace(("client accepted", 0));
    let mut upstream = timeout(
        Duration::from_secs(2),
        TokioTcpStream::connect(redis_address),
    )
    .await
    .map_err(|_| "late reply proxy upstream deadline elapsed".to_owned())?
    .map_err(|error| format!("connect late reply proxy upstream: {error}"))?;

    let verification = read_client_command(&mut client, phase, "reading authority check").await?;
    upstream
        .write_all(&verification)
        .await
        .map_err(|error| format!("forward authority verification: {error}"))?;
    let verification_reply = read_bulk_reply(&mut upstream).await?;
    client
        .write_all(&verification_reply)
        .await
        .map_err(|error| format!("return authority verification: {error}"))?;
    phase.send_replace(("authority reply returned", 0));

    let command = read_client_command(&mut client, phase, "reading publish").await?;
    upstream
        .write_all(&command)
        .await
        .map_err(|error| format!("forward pre-restart publish: {error}"))?;
    phase.send_replace(("publish forwarded", 0));
    let reply = read_bulk_reply(&mut upstream).await?;
    drop(upstream);
    Ok((client, reply))
}

async fn read_client_command(
    client: &mut TokioTcpStream,
    phase: &watch::Sender<(&'static str, usize)>,
    phase_name: &'static str,
) -> Result<Vec<u8>, String> {
    let mut command = Vec::new();
    loop {
        let mut chunk = [0; 8 * 1024];
        let read = timeout(Duration::from_secs(2), client.read(&mut chunk))
            .await
            .map_err(|_| "late reply proxy request deadline elapsed".to_owned())?
            .map_err(|error| format!("read late reply request: {error}"))?;
        if read == 0 {
            return Err("late reply client closed before sending a command".into());
        }
        command.extend_from_slice(&chunk[..read]);
        phase.send_replace((phase_name, command.len()));
        if command.len() > MAX_PROXY_COMMAND_BYTES {
            return Err("late reply proxy request exceeded its test bound".into());
        }
        if let Some((_, consumed)) = parse_command(&command) {
            if consumed != command.len() {
                return Err("late reply proxy received pipelined commands".into());
            }
            return Ok(command);
        }
    }
}

async fn read_bulk_reply(stream: &mut TokioTcpStream) -> Result<Vec<u8>, String> {
    let mut marker = [0; 1];
    stream
        .read_exact(&mut marker)
        .await
        .map_err(|error| format!("read Redis script reply marker: {error}"))?;
    if marker[0] != b'$' {
        return Err(format!(
            "Redis publish script returned unexpected RESP marker 0x{:02x}",
            marker[0]
        ));
    }
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n") {
        if header.len() >= 32 {
            return Err("Redis bulk reply header exceeded its bound".into());
        }
        let mut byte = [0; 1];
        stream
            .read_exact(&mut byte)
            .await
            .map_err(|error| format!("read Redis bulk reply header: {error}"))?;
        header.push(byte[0]);
    }
    header.truncate(header.len() - 2);
    let length = std::str::from_utf8(&header)
        .map_err(|_| "Redis bulk reply length was not UTF-8")?
        .parse::<usize>()
        .map_err(|_| "Redis bulk reply length was invalid")?;
    if length > 64 {
        return Err("Redis script reply exceeded its test bound".into());
    }
    let mut reply = Vec::with_capacity(length + 8);
    reply.push(b'$');
    reply.extend_from_slice(&header);
    reply.extend_from_slice(b"\r\n");
    let mut body = vec![0; length + 2];
    stream
        .read_exact(&mut body)
        .await
        .map_err(|error| format!("read Redis bulk reply body: {error}"))?;
    if !body.ends_with(b"\r\n") {
        return Err("Redis bulk reply terminator was malformed".into());
    }
    reply.extend_from_slice(&body);
    Ok(reply)
}

fn port_reusable(address: SocketAddr) -> bool {
    for _ in 0..30 {
        if TcpListener::bind(address).is_ok() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}
