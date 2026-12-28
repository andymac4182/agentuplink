//! Evidence rules for the group restart scenarios. Keep the unit controls
//! outside the filter for the sixteen process tests.
use super::*;
use std::{ffi::OsStr, os::unix::fs::DirBuilderExt};
use tokio::time::{Instant as Clock, Interval};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum StateLayout {
    // Ordinary runs keep the same per-relay directories and filenames.
    Default,
    Separate,
    Shared,
}

impl StateLayout {
    pub(super) fn select(value: Option<&OsStr>) -> GateResult<Self> {
        match value {
            None => Ok(Self::Default),
            Some(s) if s == "separate" => Ok(Self::Separate),
            Some(s) if s == "shared" => Ok(Self::Shared),
            Some(_) => Err("TUNNEL_RESTART_STATE_LAYOUT must be separate or shared"),
        }
    }

    // Same private filesystem, files and writers. Only the parent directory
    // synced on each relay's atomic replacement varies between the two runs.
    pub(super) fn relay_path(self, authority: &Path, node: &str) -> GateResult<PathBuf> {
        let name = format!("{node}-versions.json");
        match self {
            Self::Shared => Ok(authority.with_file_name(name)),
            Self::Default | Self::Separate => {
                let directory = authority.with_file_name(format!("{node}-state"));
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&directory)
                    .map_err(|_| "create private relay state directory")?;
                Ok(directory.join(if self == Self::Default {
                    "versions.json"
                } else {
                    name.as_str()
                }))
            }
        }
    }
}

pub(super) fn staged_checkpoint_progress(staged: u64, relays: &[u64], during: u64) -> GateResult {
    require(
        during > staged,
        "authority issued no checkpoint after staging",
    )?;
    require(
        relays.len() == 3
            && relays
                .iter()
                .all(|&version| version > 0 && version <= during),
        "missing relay checkpoint or checkpoint above the authority counter",
    )?;
    require(
        relays.iter().any(|&version| version > staged),
        "no relay persisted a checkpoint issued after staging",
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SplitReply {
    Echo,
    ClusterUnready,
    Unavailable,
    UnknownExecution,
}

impl SplitReply {
    pub(super) fn parse(status: u16, body: &[u8], expected: &[u8]) -> GateResult<Self> {
        if status == 200 {
            require(body == expected, "split canary returned a different echo")?;
            return Ok(Self::Echo);
        }
        require(status == 503, "unexpected split canary status")?;
        // Serde also accepts positional arrays for structs. Require an
        // object, then reject missing, duplicate and non-string fields.
        require(
            body.trim_ascii_start().starts_with(b"{"),
            "split refusal was not an object",
        )?;
        #[derive(Deserialize)]
        struct Refusal<'a> {
            code: &'a str,
            execution: &'a str,
        }
        let refusal: Refusal<'_> =
            serde_json::from_slice(body).map_err(|_| "invalid split canary refusal")?;
        match (refusal.code, refusal.execution) {
            ("CLUSTER_UNREADY", "not_dispatched") => Ok(Self::ClusterUnready),
            (
                "PEER_UNAVAILABLE" | "DEVICE_OFFLINE" | "AUTHORIZATION_UNAVAILABLE",
                "not_dispatched",
            ) => Ok(Self::Unavailable),
            ("PEER_UNAVAILABLE", "unknown") => Ok(Self::UnknownExecution),
            _ => Err("unexpected split canary outcome"),
        }
    }

    pub(super) fn require_takeover(old: Self, new: Self) -> GateResult {
        require(
            old == Self::ClusterUnready,
            "old owner did not return 503 CLUSTER_UNREADY before dispatch",
        )?;
        require(new == Self::Echo, "new owner did not return its exact echo")
    }
}

pub(super) const SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

pub(super) enum Event {
    OldEcho,
    NewEcho,
    Tick,
}

/// Poll the passive observer even while either HTTP exchange is in flight.
/// Pin both calls across ticks. A tick never cancels or retries a request.
pub(super) async fn observe_pair(
    ticks: &mut Interval,
    old: impl Future<Output = GateResult<SplitReply>>,
    new: impl Future<Output = GateResult<SplitReply>>,
    mut observe: impl FnMut(Event) -> GateResult,
) -> GateResult<(SplitReply, SplitReply)> {
    let deadline = Clock::now() + EXCHANGE_BOUND;
    let expired = tokio::time::sleep_until(deadline);
    tokio::pin!(old, new, expired);
    let mut old_reply = None;
    let mut new_reply = None;
    loop {
        tokio::select! {
            biased;
            _ = &mut expired => return Err("split canary exchange deadline"),
            _ = ticks.tick() => observe(Event::Tick)?,
            result = &mut new, if new_reply.is_none() => {
                let reply = result?;
                if reply == SplitReply::Echo {
                    observe(Event::NewEcho)?;
                }
                new_reply = Some(reply);
            }
            result = &mut old, if old_reply.is_none() => {
                let reply = result?;
                if reply == SplitReply::Echo {
                    observe(Event::OldEcho)?;
                }
                old_reply = Some(reply);
            }
        }
        if let (Some(old), Some(new)) = (old_reply, new_reply) {
            require(Clock::now() < deadline, "split canary exchange deadline")?;
            return Ok((old, new));
        }
    }
}

pub(super) struct SplitRounds {
    latest: PublicationObservation,
    baseline: PublicationObservation,
    target: Option<AdoptionTarget>,
    started: Clock,
    last_adoption: Clock,
    adopted: u32,
    pairs: u32,
}

impl SplitRounds {
    pub(super) fn start(started: Clock, latest: PublicationObservation) -> GateResult<Self> {
        require(
            latest.confirmed.is_some(),
            "new owner served before confirmation",
        )?;
        Ok(Self {
            baseline: latest.clone(),
            latest,
            target: None,
            started,
            last_adoption: started,
            adopted: 0,
            pairs: 0,
        })
    }

    pub(super) fn sample(&mut self, fixture: &Fixture) -> GateResult {
        self.observe(fixture.publication(Some(&self.latest))?, || {
            fixture.relay_version(&fixture.relays[1])
        })
    }

    fn observe(
        &mut self,
        latest: PublicationObservation,
        relay: impl FnOnce() -> GateResult<MembershipVersionState>,
    ) -> GateResult {
        self.latest = latest;
        if self.target.is_none() {
            self.target = self.latest.next_target(&self.baseline)?;
        }
        let adopted = match &self.target {
            Some(round) => round.adopted_by(&relay()?),
            None => false,
        };
        // Charge the evidence reads to the original round deadline. A late
        // observation cannot establish when the file was actually written.
        let now = Clock::now();
        require(
            now < self.last_adoption + PUBLISH_BOUND,
            "new owner did not adopt the next confirmed round",
        )?;
        if adopted {
            let round = self.target.take().ok_or("missing split target")?;
            require(
                round.expires_at > Utc::now(),
                "split adoption target expired",
            )?;
            self.adopted += 1;
            eprintln!(
                "split: adopted round {}, membership floor {}, checkpoint floor {}, elapsed_ms={}",
                self.adopted,
                round
                    .minimum_versions
                    .get("relay-b")
                    .ok_or("missing new-owner membership floor")?,
                round.checkpoint_version,
                self.started.elapsed().as_millis(),
            );
            self.baseline = self.latest.clone();
            self.last_adoption = now;
        }
        Ok(())
    }

    pub(super) fn check_pair(
        &mut self,
        sent: Clock,
        old: SplitReply,
        new: SplitReply,
    ) -> GateResult<bool> {
        if let Err(error) = SplitReply::require_takeover(old, new) {
            eprintln!(
                "split: verified_pairs={} old={old:?} new={new:?} checkpoint={} adopted={}",
                self.pairs, self.latest.checkpoint_high_water, self.adopted,
            );
            return Err(error);
        }
        self.pairs += 1;
        if self.adopted >= 2
            && sent >= self.started + Duration::from_secs(40)
            && sent >= self.last_adoption
        {
            eprintln!(
                "split: verified_pairs={} old=503/CLUSTER_UNREADY/not_dispatched new=exact_echo",
                self.pairs
            );
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SplitReply::*;
    use std::future::ready;

    #[test]
    fn progress_must_reach_a_relay_after_staging() {
        // Four before the restart, eight at staging. Neither that intervening
        // growth nor a later reservation that no relay saved is enough.
        assert!(staged_checkpoint_progress(8, &[6, 7, 8], 8).is_err());
        assert!(staged_checkpoint_progress(8, &[6, 7, 8], 12).is_err());
        assert!(staged_checkpoint_progress(8, &[6, 9, 13], 12).is_err());
        assert!(staged_checkpoint_progress(8, &[6, 9], 12).is_err());
        staged_checkpoint_progress(8, &[6, 7, 9], 12).unwrap();
    }

    #[test]
    fn only_a_pre_dispatch_cluster_refusal_and_exact_echo_prove_takeover() {
        let parse = |status, body: &[u8]| SplitReply::parse(status, body, b"expected");
        let refusal = br#"{"code":"CLUSTER_UNREADY","execution":"not_dispatched","message":"synthetic-private"}"#;
        let old = parse(503, refusal).unwrap();
        let new = parse(200, b"expected").unwrap();
        SplitReply::require_takeover(old, new).unwrap();
        for status in [200, 403, 502, 504] {
            assert!(parse(status, refusal).is_err());
        }
        for invalid in [
            &b"not-json"[..],
            br#"["CLUSTER_UNREADY","not_dispatched"]"#,
            br#"{"code":"CLUSTER_UNREADY"}"#,
            br#"{"code":"CLUSTER_UNREADY","execution":"unknown"}"#,
            br#"{"code":"CLUSTER_UNREADY","execution":"completed"}"#,
            br#"{"code":"CLUSTER_UNREADY","execution":"unknown","execution":"not_dispatched"}"#,
            br#"{"code":"synthetic-private","execution":"not_dispatched"}"#,
        ] {
            let error = parse(503, invalid).unwrap_err();
            assert!(!error.contains("synthetic-private"));
        }
        let unknown = parse(503, br#"{"code":"PEER_UNAVAILABLE","execution":"unknown"}"#).unwrap();
        assert_eq!(unknown, UnknownExecution);
        for wrong in [Echo, Unavailable, unknown] {
            assert!(SplitReply::require_takeover(wrong, new).is_err());
        }
        for wrong in [ClusterUnready, Unavailable, unknown] {
            assert!(SplitReply::require_takeover(old, wrong).is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn failed_or_late_exchange_cannot_be_counted_as_refusal() {
        let mut ticks = tokio::time::interval(SAMPLE_INTERVAL);
        let mut first_echo = None;
        let started = Clock::now();
        let pair = observe_pair(
            &mut ticks,
            async {
                sleep(EXCHANGE_BOUND).await;
                Ok(ClusterUnready)
            },
            ready(Ok(Echo)),
            |event| {
                if matches!(event, Event::NewEcho) {
                    assert!(first_echo.replace(Clock::now()).is_none());
                }
                Ok(())
            },
        )
        .await;
        assert_eq!(first_echo, Some(started));
        assert_eq!(pair, Err("split canary exchange deadline"));
        let failed = observe_pair(
            &mut ticks,
            ready(Err("transport failure")),
            ready(Ok(Echo)),
            |_| Ok(()),
        )
        .await;
        assert_eq!(failed, Err("transport failure"));
    }

    fn publication(version: u64, checkpoint: u64) -> PublicationObservation {
        serde_json::from_value(json!({
            "schema_version": 1, "inventory": {}, "expected_redis_run_id": "run",
            "membership_high_water": version, "checkpoint_high_water": checkpoint,
            "known_node_ids": ["relay-a", "relay-b", "relay-c"],
            "confirmed": {"inventory_revision": 1, "membership_version": version,
                "expires_at": Utc::now() + chrono::Duration::seconds(55)}
        }))
        .unwrap()
    }

    fn relay(version: u64, checkpoint: u64) -> MembershipVersionState {
        MembershipVersionState {
            checkpoint_version: Some(checkpoint),
            node_versions: ["relay-a", "relay-b", "relay-c"]
                .into_iter()
                .map(|node| (node.to_owned(), version))
                .collect(),
        }
    }

    // Hold one exchange from second 20 to second 27 on the paused clock.
    // The observed relay checkpoint crosses the fixed floor at ready_at.
    async fn delayed_pair(ready_at: Duration) -> GateResult<SplitRounds> {
        let start = Clock::now();
        let mut rounds = SplitRounds::start(start, publication(1, 4))?;
        tokio::time::advance(Duration::from_secs(20)).await;
        let mut ticks = tokio::time::interval(SAMPLE_INTERVAL);
        let (old, new) = observe_pair(
            &mut ticks,
            async {
                sleep(Duration::from_secs(7)).await;
                Ok(ClusterUnready)
            },
            ready(Ok(Echo)),
            |event| {
                if matches!(event, Event::Tick) {
                    let checkpoint = if start.elapsed() >= ready_at { 10 } else { 9 };
                    rounds.observe(publication(2, checkpoint), || Ok(relay(2, checkpoint)))?;
                }
                Ok(())
            },
        )
        .await?;
        SplitReply::require_takeover(old, new)?;
        assert!(start.elapsed() >= Duration::from_secs(27));
        Ok(rounds)
    }

    #[tokio::test(start_paused = true)]
    async fn a_final_pair_must_start_after_both_adoptions_and_the_full_watch() {
        for (spacing, eligible) in [(18, false), (20, true)] {
            let start = Clock::now();
            let mut rounds = SplitRounds::start(start, publication(1, 4)).unwrap();
            for version in [2, 3] {
                tokio::time::advance(Duration::from_secs(spacing)).await;
                let floor = 5 + version;
                rounds
                    .observe(publication(version, floor - 1), || {
                        Ok(relay(version, floor - 1))
                    })
                    .unwrap();
                let in_flight = Clock::now();
                assert!(!rounds.check_pair(in_flight, ClusterUnready, Echo).unwrap());
                tokio::time::advance(SAMPLE_INTERVAL).await;
                rounds
                    .observe(publication(version, floor), || Ok(relay(version, floor)))
                    .unwrap();
                assert!(!rounds.check_pair(in_flight, ClusterUnready, Echo).unwrap());
            }
            assert_eq!(
                rounds
                    .check_pair(Clock::now(), ClusterUnready, Echo)
                    .unwrap(),
                eligible
            );
            tokio::time::sleep_until(start + Duration::from_secs(40)).await;
            assert!(
                rounds
                    .check_pair(Clock::now(), ClusterUnready, Echo)
                    .unwrap()
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn adoption_is_timed_independently_of_a_slow_old_owner() {
        let rounds = delayed_pair(Duration::from_secs(24)).await.unwrap();
        assert_eq!(rounds.adopted, 1);
        assert!(
            (Duration::from_secs(24)..PUBLISH_BOUND)
                .contains(&(rounds.last_adoption - rounds.started))
        );
        assert!(matches!(
            delayed_pair(PUBLISH_BOUND).await,
            Err("new owner did not adopt the next confirmed round")
        ));
    }

    #[tokio::test]
    async fn a_clean_exit_before_signalling_is_never_a_requested_stop() {
        let mut process = ManagedProcess::spawn(
            "already-exited-authority",
            ProcessSpec::new("sh").arg("-c").arg("exit 0"),
        )
        .await
        .unwrap();
        let status = timeout(IO_BOUND, process.wait()).await.unwrap().unwrap();
        assert!(status.success());
        assert_eq!(
            authority_exit::finish(process, authority_exit::Expected::RequestedStop).await,
            Err("authority exited before the stop request"),
        );
    }

    #[test]
    fn layouts_change_only_the_private_parent_and_invalid_modes_fail_closed() {
        let root = tempfile::tempdir().unwrap();
        let authority = root.path().join("membership-state.json");
        let default = StateLayout::select(None).unwrap();
        assert_eq!(
            default.relay_path(&authority, "default").unwrap(),
            root.path().join("default-state/versions.json")
        );
        let separate = StateLayout::select(Some(OsStr::new("separate"))).unwrap();
        let shared = StateLayout::select(Some(OsStr::new("shared"))).unwrap();
        let mut parents = BTreeSet::new();
        for node in ["relay-a", "relay-b", "relay-c"] {
            let alone = separate.relay_path(&authority, node).unwrap();
            let together = shared.relay_path(&authority, node).unwrap();
            assert_eq!(alone.file_name(), together.file_name());
            assert_eq!(together.parent(), authority.parent());
            let parent = alone.parent().unwrap();
            assert_eq!(parent.parent(), authority.parent());
            assert!(parent.is_dir() && parents.insert(parent.to_path_buf()));
        }
        for invalid in ["", "shared ", "synthetic-private"] {
            let error = StateLayout::select(Some(OsStr::new(invalid))).unwrap_err();
            assert_eq!(
                error,
                "TUNNEL_RESTART_STATE_LAYOUT must be separate or shared"
            );
        }
    }
}
