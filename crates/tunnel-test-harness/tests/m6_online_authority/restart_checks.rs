//! Evidence rules for the group restart scenarios. Keep the unit controls
//! outside the filter for the sixteen process tests.
use super::*;
use std::{ffi::OsStr, os::unix::fs::DirBuilderExt, sync::OnceLock};
use tokio::time::{Instant as Clock, Interval};
use tunnel_exit_node::ClientError;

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
pub(super) enum CanaryReply {
    Echo,
    GrantDenied,
    ClusterUnready,
    AuthorizationUnavailable,
    DeviceOffline,
    PeerUnavailable,
    UnknownExecution,
}

impl CanaryReply {
    pub(super) fn parse(status: u16, body: &[u8], expected: &[u8]) -> GateResult<Self> {
        if status == 200 {
            require(body == expected, "canary returned a different echo")?;
            return Ok(Self::Echo);
        }
        Self::parse_refusal(status, body)
    }

    pub(super) fn parse_refusal(status: u16, body: &[u8]) -> GateResult<Self> {
        require(status == 503, "expected HTTP 503 refusal")?;
        // Serde also accepts positional arrays for structs. Require an
        // object, then reject missing, duplicate and non-string fields.
        require(
            body.trim_ascii_start().starts_with(b"{"),
            "refusal was not an object",
        )?;
        #[derive(Deserialize)]
        struct Refusal<'a> {
            code: &'a str,
            execution: &'a str,
        }
        let refusal: Refusal<'_> = serde_json::from_slice(body).map_err(|_| "invalid refusal")?;
        match (refusal.code, refusal.execution) {
            ("CLUSTER_UNREADY", "not_dispatched") => Ok(Self::ClusterUnready),
            ("AUTHORIZATION_UNAVAILABLE", "not_dispatched") => Ok(Self::AuthorizationUnavailable),
            ("DEVICE_OFFLINE", "not_dispatched") => Ok(Self::DeviceOffline),
            ("PEER_UNAVAILABLE", "not_dispatched") => Ok(Self::PeerUnavailable),
            ("PEER_UNAVAILABLE", "unknown") => Ok(Self::UnknownExecution),
            _ => Err("unexpected refusal outcome"),
        }
    }

    pub(super) fn require_refusal(self) -> GateResult {
        match self {
            Self::ClusterUnready => Ok(()),
            Self::Echo => Err("received exact echo while a refusal was required"),
            Self::UnknownExecution => Err("unknown execution cannot prove refusal"),
            Self::GrantDenied => Err("authorization denial cannot prove cluster refusal"),
            Self::AuthorizationUnavailable | Self::DeviceOffline | Self::PeerUnavailable => {
                Err("unavailability cannot prove cluster refusal")
            }
        }
    }

    pub(super) fn served(self) -> GateResult<bool> {
        match self {
            Self::Echo => Ok(true),
            Self::ClusterUnready
            | Self::AuthorizationUnavailable
            | Self::DeviceOffline
            | Self::PeerUnavailable => Ok(false),
            Self::UnknownExecution | Self::GrantDenied => {
                Err("unexpected execution or authorization while waiting for service")
            }
        }
    }

    /// A late echo cannot supply the missing witness or move an earlier one
    /// outside the watch. Still check every refusal, including late replies.
    pub(super) fn record_old_echo(
        self,
        last: &mut Option<Duration>,
        completed: Duration,
        bound: Duration,
    ) -> GateResult {
        if self != Self::Echo {
            return self.require_refusal();
        }
        if completed < bound {
            *last = Some(completed);
        }
        Ok(())
    }

    pub(super) fn require_takeover(old: Self, new: Self) -> GateResult {
        require(
            old == Self::ClusterUnready,
            "old owner did not return 503 CLUSTER_UNREADY before dispatch",
        )?;
        require(new == Self::Echo, "new owner did not return its exact echo")
    }
}

// connect() can fail sending a control ping after DATA_READY but before
// returning a handle, so never use a generic error as a refusal.
pub(super) enum DeviceAttempt<T> {
    Accepted(T),
    OwnerBusy,
    UpgradeUnavailable,
    ClosedBeforeWelcome,
}

impl<T> DeviceAttempt<T> {
    pub(super) fn classify(result: Result<T, ClientError>) -> GateResult<Self> {
        match result {
            Ok(handle) => Ok(Self::Accepted(handle)),
            Err(ClientError::OwnerBusy) => Ok(Self::OwnerBusy),
            // The connector erases HTTP status and body from this error.
            // This needs independent evidence, even with a retry hint.
            Err(
                ClientError::Transport {
                    scope: "websocket handshake",
                    ..
                }
                | ClientError::RetryAfter { status: 503, .. },
            ) => Ok(Self::UpgradeUnavailable),
            Err(ClientError::Transport {
                scope: "control handshake",
                detail,
            }) if detail == "relay closed the control socket" => Ok(Self::ClosedBeforeWelcome),
            Err(ClientError::Transport {
                scope: "control ping",
                ..
            }) => Err("device reached DATA_READY before control ping failed"),
            Err(error) => Err(error.code()),
        }
    }

    pub(super) async fn evidence(
        self,
        stop: impl AsyncFnOnce(T) -> GateResult,
        control: impl Future<Output = GateResult<CanaryReply>>,
    ) -> GateResult<DeviceEvidence> {
        match self {
            Self::Accepted(session) => {
                let cleanup = stop(session).await;
                eprintln!("restart device: accepted=true cleanup={cleanup:?}");
                cleanup?;
                Err("device accepted while a refusal was required")
            }
            Self::OwnerBusy => Ok(DeviceEvidence::OwnerBusy),
            Self::ClosedBeforeWelcome => Ok(DeviceEvidence::ClosedBeforeWelcome),
            Self::UpgradeUnavailable => {
                control.await?.require_refusal()?;
                Ok(DeviceEvidence::ControlRefused)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum DeviceEvidence {
    OwnerBusy,
    ControlRefused,
    ClosedBeforeWelcome,
}

#[derive(Default, Debug)]
pub(super) struct RefusalWatch {
    authorization_unavailable: u32,
    cluster_refused: u32,
    closed_before_welcome: u32,
    owner_busy: u32,
    upgrade_unavailable_then_control_refused: u32,
    confirmed_pairs: u32,
}

impl RefusalWatch {
    pub(super) fn canary(&mut self, reply: CanaryReply) -> GateResult {
        // Redis can stop authorizing before the readiness gate closes.
        // Count this prefix separately. It can never complete the watch.
        if self.cluster_refused == 0 && reply == CanaryReply::AuthorizationUnavailable {
            self.authorization_unavailable += 1;
        } else {
            reply.require_refusal()?;
            self.cluster_refused += 1;
        }
        Ok(())
    }

    pub(super) fn device(&mut self, evidence: DeviceEvidence, within_watch: bool) -> GateResult {
        match evidence {
            DeviceEvidence::OwnerBusy => self.owner_busy += 1,
            DeviceEvidence::ControlRefused => self.upgrade_unavailable_then_control_refused += 1,
            DeviceEvidence::ClosedBeforeWelcome => {
                require(
                    self.upgrade_unavailable_then_control_refused == 0 && self.owner_busy == 0,
                    "untyped device close after explicit refusal",
                )?;
                self.closed_before_welcome += 1;
                return Ok(());
            }
        }
        // A conclusive pair must finish within the original watch. A late
        // failure still fails the run, and a late success earns no credit.
        if within_watch && self.cluster_refused > 0 {
            self.confirmed_pairs += 1;
        }
        Ok(())
    }

    pub(super) fn finish(&self) -> GateResult {
        require(
            self.cluster_refused > 0,
            "no pre-dispatch cluster refusal during watch",
        )?;
        require(
            self.confirmed_pairs > 0,
            "no paired consumer and device refusals within watch",
        )
    }
}

pub(super) fn original_device_stopped(
    stopped: Result<(), ClientError>,
    readiness: &tunnel_exit_node::Readiness,
) -> GateResult {
    match stopped {
        Ok(()) => Ok(()),
        Err(ClientError::Transport {
            scope: "control read",
            detail,
        }) if detail == "control socket closed"
            && matches!(readiness,
                tunnel_exit_node::Readiness::Closed { reason } if reason == "control read failed") =>
        {
            eprintln!("restart device: pre_restart_session=relay_closed joined=true");
            Ok(())
        }
        Err(_) => Err("pre-restart device shutdown failed"),
    }
}

pub(super) fn check_epoch(
    run: &str,
    epoch: u64,
    current_run: &str,
    current_epoch: u64,
) -> GateResult {
    require(run == current_run, "Redis changed during owner observation")?;
    require(
        epoch > 0 && current_epoch == epoch,
        "device owner epoch missing or changed",
    )
}

pub(super) const SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

/// The response checker and the timer run in the same select loop. Publish
/// the first checked echo synchronously so a tick can observe its baseline
/// even while the HTTP task is still joining. Never recapture it on retry.
#[derive(Default)]
pub(super) struct FirstEcho(OnceLock<(Clock, GateResult<PublicationObservation>)>);

impl FirstEcho {
    pub(super) fn check(
        &self,
        status: u16,
        body: &[u8],
        expected: &[u8],
        publication: impl FnOnce() -> GateResult<PublicationObservation>,
    ) -> GateResult<CanaryReply> {
        let reply = CanaryReply::parse(status, body, expected)?;
        if reply == CanaryReply::Echo {
            self.0.get_or_init(|| {
                let checked = Clock::now();
                (checked, publication())
            });
        }
        Ok(reply)
    }

    pub(super) fn start_if_checked(
        &self,
        rounds: &mut Option<SplitRounds>,
    ) -> GateResult<Option<Clock>> {
        if rounds.is_none()
            && let Some((checked, baseline)) = self.0.get()
        {
            *rounds = Some(SplitRounds::start(*checked, baseline.clone()?)?);
            return Ok(Some(*checked));
        }
        Ok(None)
    }
}

pub(super) enum Event {
    OldEchoComplete,
    NewEchoComplete,
    Tick,
}

/// Poll the passive observer even while either HTTP exchange is in flight.
/// Pin both calls across ticks. A tick never cancels or retries a request.
pub(super) async fn observe_pair(
    ticks: &mut Interval,
    old: impl Future<Output = GateResult<CanaryReply>>,
    new: impl Future<Output = GateResult<CanaryReply>>,
    mut observe: impl FnMut(Event) -> GateResult,
) -> GateResult<(CanaryReply, CanaryReply)> {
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
                if reply == CanaryReply::Echo {
                    observe(Event::NewEchoComplete)?;
                }
                new_reply = Some(reply);
            }
            result = &mut old, if old_reply.is_none() => {
                let reply = result?;
                if reply == CanaryReply::Echo {
                    observe(Event::OldEchoComplete)?;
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
        old: CanaryReply,
        new: CanaryReply,
    ) -> GateResult<bool> {
        if let Err(error) = CanaryReply::require_takeover(old, new) {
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
    use CanaryReply::*;
    use std::future::ready;

    #[test]
    fn only_a_completed_echo_inside_the_split_watch_proves_old_service() {
        let bound = Duration::from_secs(75);
        let earlier = bound - Duration::from_nanos(1);
        for mut last in [None, Some(earlier)] {
            let original = last;
            for late in [bound, bound + SAMPLE_INTERVAL] {
                Echo.record_old_echo(&mut last, late, bound).unwrap();
                assert_eq!(last, original);
                assert!(
                    UnknownExecution
                        .record_old_echo(&mut last, late, bound)
                        .is_err()
                );
            }
        }
        let mut last = None;
        ClusterUnready
            .record_old_echo(&mut last, earlier, bound)
            .unwrap();
        assert_eq!(last, None);
        Echo.record_old_echo(&mut last, earlier, bound).unwrap();
        assert_eq!(last, Some(earlier));
    }

    #[test]
    fn unavailability_alone_never_completes_a_refusal_watch() {
        use DeviceEvidence::{ClosedBeforeWelcome, ControlRefused, OwnerBusy};
        let unavailable = CanaryReply::parse_refusal(
            503,
            br#"{"code":"AUTHORIZATION_UNAVAILABLE","execution":"not_dispatched"}"#,
        )
        .unwrap();
        assert_eq!(unavailable, AuthorizationUnavailable);
        assert!(RefusalWatch::default().finish().is_err());
        for (reply, device) in [
            (unavailable, OwnerBusy),
            (ClusterUnready, ClosedBeforeWelcome),
        ] {
            let mut watch = RefusalWatch::default();
            watch.canary(reply).unwrap();
            watch.device(device, true).unwrap();
            assert!(watch.finish().is_err());
        }
        let mut late = RefusalWatch::default();
        late.canary(ClusterUnready).unwrap();
        late.device(ControlRefused, false).unwrap();
        assert!(late.finish().is_err());
        for wrong in [
            Echo,
            GrantDenied,
            unavailable,
            DeviceOffline,
            PeerUnavailable,
            UnknownExecution,
        ] {
            assert!(wrong.require_refusal().is_err());
            let mut watch = RefusalWatch::default();
            watch.canary(ClusterUnready).unwrap();
            assert!(watch.canary(wrong).is_err());
        }
        for device in [ControlRefused, OwnerBusy] {
            let mut watch = RefusalWatch::default();
            watch.canary(unavailable).unwrap();
            watch.device(ClosedBeforeWelcome, true).unwrap();
            watch.canary(ClusterUnready).unwrap();
            watch.device(device, true).unwrap();
            assert_eq!(
                (watch.cluster_refused, watch.authorization_unavailable),
                (1, 1)
            );
            watch.finish().unwrap();
            assert!(watch.device(ClosedBeforeWelcome, true).is_err());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn connection_cleanup_cannot_hide_a_response_or_certify_a_refusal() {
        for (reply, failure) in [
            (Echo, "canary cleanup failed after exact echo"),
            (
                ClusterUnready,
                "canary cleanup failed after cluster refusal",
            ),
        ] {
            let observed = Some(Ok(reply));
            assert_eq!(finish_exchange("clean", observed, Ok(())), Ok(reply));
            let failed = EchoTask(Some(tokio::spawn(async { Err("connection failed") })));
            let failed = failed.shutdown().await;
            let stalled = EchoTask(Some(tokio::spawn(std::future::pending::<GateResult>())));
            let late = EchoTask(Some(tokio::spawn(async {
                sleep(IO_BOUND).await;
                Ok(())
            })));
            let late = late.shutdown().await;
            assert_eq!(late, Err("canary connection join deadline"));
            for cleanup in [
                failed,
                late,
                stalled.shutdown().await,
                Err("exchange deadline"),
            ] {
                assert_eq!(finish_exchange("failed", observed, cleanup), Err(failure));
            }
        }
        assert!(finish_exchange("absent", None, Ok(())).is_err());
        assert!(finish_exchange("transport", None, Err("no response")).is_err());
        assert!(finish_exchange("malformed", Some(Err("wrong echo")), Ok(())).is_err());
    }

    #[tokio::test]
    async fn accepted_sessions_and_lost_control_pings_never_count_as_refusals() {
        use tunnel_exit_node::credentials::CredentialError;
        let rejected = ClientError::Credential(CredentialError::RelayRefusedIdentity);
        let local =
            ClientError::Credential(CredentialError::InvalidPem("synthetic-private".into()));
        assert!(recovery::relay_refused_identity(&rejected));
        assert!(!recovery::relay_refused_identity(&local));
        let classify = DeviceAttempt::<()>::classify;
        let transport = |scope| ClientError::Transport {
            scope,
            detail: "synthetic-private".into(),
        };
        let busy = classify(Err(ClientError::OwnerBusy)).unwrap();
        assert_eq!(
            busy.evidence(async |_| Ok(()), ready(Err("no control probe")))
                .await,
            Ok(DeviceEvidence::OwnerBusy)
        );
        let unavailable = || classify(Err(transport("websocket handshake"))).unwrap();
        for reply in [
            Err("no reply"),
            Ok(Echo),
            Ok(AuthorizationUnavailable),
            Ok(PeerUnavailable),
            Ok(DeviceOffline),
            Ok(UnknownExecution),
        ] {
            assert!(
                unavailable()
                    .evidence(async |_| Ok(()), ready(reply))
                    .await
                    .is_err()
            );
        }
        assert_eq!(
            unavailable()
                .evidence(async |_| Ok(()), ready(Ok(ClusterUnready)))
                .await,
            Ok(DeviceEvidence::ControlRefused)
        );
        assert!(matches!(
            classify(Err(ClientError::RetryAfter {
                status: 503,
                retry_after_ms: 10
            })),
            Ok(DeviceAttempt::UpgradeUnavailable)
        ));
        assert!(matches!(
            classify(Err(transport("control ping"))),
            Err("device reached DATA_READY before control ping failed")
        ));
        for error in [
            transport("control handshake"),
            transport("control read"),
            ClientError::HandshakeTimeout,
        ] {
            assert!(classify(Err(error)).is_err());
        }
        for (cleanup, failure) in [
            (Ok(()), "device accepted while a refusal was required"),
            (Err("stop failed"), "stop failed"),
        ] {
            let accepted = classify(Ok(())).unwrap();
            assert_eq!(
                accepted
                    .evidence(async |_| cleanup, ready(Ok(ClusterUnready)))
                    .await,
                Err(failure)
            );
        }
        let body = br#"{"code":"CLUSTER_UNREADY","execution":"not_dispatched"}"#;
        for status in [101, 200, 429, 502] {
            assert!(CanaryReply::parse_refusal(status, body).is_err());
        }
        CanaryReply::parse_refusal(503, body)
            .unwrap()
            .require_refusal()
            .unwrap();
    }

    #[test]
    fn a_claim_followed_by_release_still_changes_the_epoch() {
        check_epoch("copy", 2, "copy", 2).unwrap();
        for (run, epoch) in [("copy", 3), ("copy", 1), ("copy", 0), ("new-run", 2)] {
            assert!(check_epoch("copy", 2, run, epoch).is_err());
        }
        assert!(check_epoch("copy", 0, "copy", 0).is_err());
    }

    #[test]
    fn only_an_exact_pre_restart_control_close_is_an_expected_session_loss() {
        use tunnel_exit_node::Readiness;
        let closed = Readiness::Closed {
            reason: "control read failed".to_owned(),
        };
        let relay_close = || {
            Err(ClientError::Transport {
                scope: "control read",
                detail: "control socket closed".to_owned(),
            })
        };
        original_device_stopped(relay_close(), &closed).unwrap();
        assert!(original_device_stopped(relay_close(), &Readiness::Stopping).is_err());
        assert!(original_device_stopped(Err(ClientError::SupervisorPanicked), &closed).is_err());
        assert!(
            original_device_stopped(
                Err(ClientError::Transport {
                    scope: "control read",
                    detail: "transport failure".to_owned()
                }),
                &closed
            )
            .is_err()
        );
    }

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
        let parse = |status, body: &[u8]| CanaryReply::parse(status, body, b"expected");
        let refusal = br#"{"code":"CLUSTER_UNREADY","execution":"not_dispatched","message":"synthetic-private"}"#;
        let old = parse(503, refusal).unwrap();
        let new = parse(200, b"expected").unwrap();
        CanaryReply::require_takeover(old, new).unwrap();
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
        for wrong in [
            Echo,
            AuthorizationUnavailable,
            DeviceOffline,
            PeerUnavailable,
            unknown,
        ] {
            assert!(CanaryReply::require_takeover(wrong, new).is_err());
        }
        for wrong in [
            ClusterUnready,
            AuthorizationUnavailable,
            DeviceOffline,
            PeerUnavailable,
            unknown,
        ] {
            assert!(CanaryReply::require_takeover(old, wrong).is_err());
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
                if matches!(event, Event::NewEchoComplete) {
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

    #[tokio::test(start_paused = true)]
    async fn successful_cleanup_cannot_postpone_the_first_adoption_deadline() {
        let first = FirstEcho::default();
        let mut rounds = None;
        let refusal = br#"{"code":"CLUSTER_UNREADY","execution":"not_dispatched"}"#;
        let unexpected =
            || -> GateResult<PublicationObservation> { panic!("unexpected publication read") };
        assert_eq!(
            first.check(503, refusal, b"echo", unexpected),
            Ok(ClusterUnready)
        );
        assert!(first.check(200, b"wrong", b"echo", unexpected).is_err());
        assert_eq!(first.start_if_checked(&mut rounds), Ok(None));
        let broken = FirstEcho::default();
        assert_eq!(
            broken.check(200, b"echo", b"echo", || Err("baseline failed")),
            Ok(Echo)
        );
        assert_eq!(broken.check(200, b"echo", b"echo", unexpected), Ok(Echo));
        assert_eq!(broken.start_if_checked(&mut rounds), Err("baseline failed"));
        let mut ticks = tokio::time::interval(SAMPLE_INTERVAL);
        let start = Clock::now();
        let cleanup = Duration::from_millis(1500);
        let mut sampled_during_cleanup = false;
        let (old, new) = observe_pair(
            &mut ticks,
            ready(Ok(ClusterUnready)),
            async {
                let checked = first.check(200, b"echo", b"echo", || Ok(publication(1, 4)));
                let task = EchoTask(Some(tokio::spawn(async move {
                    sleep(cleanup).await;
                    Ok(())
                })));
                finish_exchange("delayed-success", Some(checked), task.shutdown().await)
            },
            |event| {
                if let Some(checked) = first.start_if_checked(&mut rounds)? {
                    assert_eq!(checked, start);
                }
                if matches!(event, Event::Tick)
                    && let Some(watch) = &mut rounds
                {
                    sampled_during_cleanup |= start.elapsed() < cleanup;
                    watch.observe(publication(2, 9), || Ok(relay(2, 9)))?;
                }
                Ok(())
            },
        )
        .await
        .unwrap();
        CanaryReply::require_takeover(old, new).unwrap();
        assert!(sampled_during_cleanup);
        assert_eq!(first.check(200, b"echo", b"echo", unexpected), Ok(Echo));
        assert_eq!(first.start_if_checked(&mut rounds), Ok(None));
        let mut rounds = rounds.unwrap();
        assert_eq!(rounds.started, start);
        assert_eq!(rounds.baseline.membership_high_water, 1);
        assert_eq!(rounds.target.as_ref().unwrap().checkpoint_version, 10);
        // T+25.5 s is only 24 s after cleanup. A clock started at the
        // completed exchange would wrongly accept the first adoption.
        tokio::time::sleep_until(start + Duration::from_millis(25_500)).await;
        assert!(Clock::now() < start + cleanup + PUBLISH_BOUND);
        assert_eq!(
            rounds.observe(publication(2, 10), || Ok(relay(2, 10))),
            Err("new owner did not adopt the next confirmed round")
        );
        assert_eq!(rounds.adopted, 0);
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
        CanaryReply::require_takeover(old, new)?;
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
