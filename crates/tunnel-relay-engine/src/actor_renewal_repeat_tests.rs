//! T3C-67: a renewal that gets no answer is read again, and only that, and
//! only while the stream's own permission and the challenge's window last.
//! What counts as no answer is `only_silence_is_no_answer` in the catalog.

use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use tunnel_catalog::{
    AttachmentTicket, AttachmentTicketConsumeRequest, AttachmentTicketIssueRequest,
    AuthenticatedConsumer, Catalog, CatalogError, CatalogFixture, ConsumedAttachmentTicket,
    DeviceChallengeSnapshot, DeviceIdentity, DeviceListFilter, DeviceSummary, GrantSnapshot,
    GrantSpec, NodeFenceState, OwnerClaim, OwnerClaimRequest, OwnerToken, RelayBeacon,
    SignedMembershipRecord, UnknownWriteCause,
};
use uuid::Uuid;

use super::{
    Command, clean_close_refresh_tests::Fixture, renewal_repeat::REPEATS_IN_FLIGHT,
    unary_challenge_freshness_tests,
};

type Result<T> = std::result::Result<T, CatalogError>;
type Meeting = fn(usize) -> Meets;

/// What one read meets.
#[derive(Clone, Copy, Debug)]
enum Meets {
    Refused,
    Reset,
    Timeout,
    /// Nothing at all, for as long as anyone waits.
    Silence,
    Valid,
    Revoked,
    OtherOwner,
    Conflict,
    LostWrite,
}

/// Only the read for a challenge is asked of it.
struct Script {
    snapshot: DeviceChallengeSnapshot,
    meets: Meeting,
    reads: AtomicUsize,
}

impl Script {
    async fn read(&self) -> Result<Option<DeviceChallengeSnapshot>> {
        let io = |kind| Err(CatalogError::Database(io::Error::from(kind).into()));
        match (self.meets)(self.reads.fetch_add(1, Ordering::AcqRel)) {
            Meets::Refused => io(io::ErrorKind::ConnectionRefused),
            Meets::Reset => io(io::ErrorKind::ConnectionReset),
            Meets::Timeout => io(io::ErrorKind::TimedOut),
            Meets::Silence => std::future::pending().await,
            Meets::Valid => Ok(Some(self.snapshot.clone())),
            Meets::Revoked => Ok(None),
            Meets::OtherOwner => {
                let mut snapshot = self.snapshot.clone();
                snapshot.owner.as_mut().expect("an owner").token.boot_id = "another".into();
                Ok(Some(snapshot))
            }
            Meets::Conflict => Err(CatalogError::Conflict("another Redis run")),
            Meets::LostWrite => Err(CatalogError::WriteOutcomeUnknown(
                UnknownWriteCause::ReplyTimeout,
            )),
        }
    }
}

/// An open stream that has a permission, before a catalog that does this.
async fn stream(label: &str, meets: Meeting) -> (Fixture, Arc<Script>) {
    let mut fixture = Fixture::new(label).await;
    let script = script(
        fixture.grant.clone(),
        fixture.actor.sessions[&fixture.key.scope()].owner.clone(),
        fixture.identity.clone(),
        meets,
    );
    fixture.actor.catalog = script.clone();
    (fixture, script)
}

fn script(
    grant: GrantSnapshot,
    owner: OwnerToken,
    identity: DeviceIdentity,
    meets: Meeting,
) -> Arc<Script> {
    Arc::new(Script {
        snapshot: DeviceChallengeSnapshot {
            grant,
            owner: Some(OwnerClaim {
                token: owner,
                lease_expires_at: Utc::now() + chrono::Duration::minutes(1),
            }),
            identity: Some(identity),
        },
        meets,
        reads: AtomicUsize::new(0),
    })
}

impl Fixture {
    fn permission_ends_in(&mut self, time: Duration) {
        self.stream_mut().authorized_until = Some(Instant::now() + time);
    }

    /// The exit asks for a new permission, and the relay deals with whatever
    /// came of it. How long that took is returned.
    async fn renew(&mut self) -> Duration {
        let asked = Instant::now();
        self.challenge("renewal");
        let outcome = async {
            loop {
                let command = self.actor.rx.recv().await.expect("a command");
                // The fixture's own first read is not waited for before.
                if matches!(&command, Command::ChallengeAuthorized { challenge, .. }
                    if challenge.challenge_id == "renewal")
                {
                    return command;
                }
            }
        };
        let command = tokio::time::timeout(Duration::from_secs(10), outcome)
            .await
            .expect("an outcome");
        let took = asked.elapsed();
        self.actor.handle(command).await;
        took
    }

    /// Unanswered renewals, and those answered late.
    fn counted(&self) -> (u64, u64) {
        let load = &self.actor.actor_load;
        (
            load.renewals_unanswered.load(Ordering::Relaxed),
            load.renewals_answered_late.load(Ordering::Relaxed),
        )
    }

    fn refusal(&mut self) -> String {
        let mut refused = self.refused();
        assert_eq!(refused.len(), 1, "{refused:?}");
        refused.remove(0).1
    }
}

#[tokio::test]
async fn a_renewal_outlasts_each_kind_of_silence() {
    let silences: [Meeting; 3] = [
        |read| [Meets::Refused, Meets::Valid][read / 3],
        |read| [Meets::Reset, Meets::Valid][read / 3],
        |read| [Meets::Timeout, Meets::Valid][read / 3],
    ];
    for meets in silences {
        let kind = meets(0);
        let (mut fixture, script) = stream("outlasts", meets).await;
        let before = fixture.stream().authorized_until;
        let took = fixture.renew().await;
        assert!(took >= Duration::from_millis(300), "{kind:?}: {took:?}");
        assert_eq!(fixture.confirmed(), ["renewal"], "{kind:?}");
        assert_eq!(script.reads.load(Ordering::Acquire), 4, "{kind:?}");
        assert!(!fixture.stream().terminal, "{kind:?}");
        assert!(fixture.stream().authorized_until > before, "{kind:?}");
        assert_eq!(fixture.counted(), (1, 1), "{kind:?}");
    }
}

#[tokio::test]
async fn an_answered_renewal_is_read_once() {
    let (mut fixture, script) = stream("once", |_| Meets::Valid).await;
    fixture.renew().await;
    assert_eq!(fixture.confirmed(), ["renewal"]);
    assert_eq!(script.reads.load(Ordering::Acquire), 1);
    assert_eq!(fixture.counted(), (0, 0));
}

#[tokio::test]
async fn an_error_that_is_an_answer_is_not_repeated() {
    let answers: [Meeting; 2] = [|_| Meets::Conflict, |_| Meets::LostWrite];
    for meets in answers {
        let (mut fixture, script) = stream("answer", meets).await;
        fixture.renew().await;
        assert_eq!(fixture.refusal(), "authorization unavailable");
        assert_eq!(script.reads.load(Ordering::Acquire), 1, "{:?}", meets(0));
        assert!(fixture.stream().terminal);
        assert_eq!(fixture.counted(), (0, 0));
    }
}

#[tokio::test]
async fn what_changed_during_the_silence_ends_the_stream_at_the_first_answer() {
    let changes: [(Meeting, &str, u64); 3] = [
        (
            |read| [Meets::Reset, Meets::Revoked][read.min(1)],
            "grant unavailable",
            1,
        ),
        (
            |read| [Meets::Reset, Meets::OtherOwner][read.min(1)],
            "authorization changed",
            1,
        ),
        (
            |read| [Meets::Reset, Meets::Conflict][read.min(1)],
            "authorization unavailable",
            0,
        ),
    ];
    for (meets, reason, answered) in changes {
        let (mut fixture, script) = stream("changed", meets).await;
        fixture.renew().await;
        assert_eq!(fixture.refusal(), reason);
        assert_eq!(script.reads.load(Ordering::Acquire), 2, "{reason}");
        assert!(fixture.stream().terminal, "{reason}");
        assert_eq!(fixture.counted(), (1, answered), "{reason}");
    }
}

/// The old permission is the limit, whether the catalog fails or is silent.
#[tokio::test]
async fn repeats_end_with_the_permission() {
    let silences: [Meeting; 2] = [
        |_| Meets::Refused,
        |read| [Meets::Reset, Meets::Silence][read.min(1)],
    ];
    for meets in silences {
        let (mut fixture, script) = stream("limit", meets).await;
        fixture.permission_ends_in(Duration::from_millis(900));
        let took = fixture.renew().await;
        assert!(took >= Duration::from_millis(700), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert!(script.reads.load(Ordering::Acquire) >= 2);
        assert_eq!(fixture.refusal(), "authorization unavailable");
        assert!(fixture.stream().terminal);
        assert_eq!(fixture.counted(), (1, 0));
    }
}

#[tokio::test]
async fn repeats_end_with_the_window_of_the_challenge() {
    let (mut fixture, _script) = stream("window", |_| Meets::Refused).await;
    fixture.actor.options.challenge_interval = Duration::from_millis(900);
    fixture.permission_ends_in(Duration::from_secs(60));
    let took = fixture.renew().await;
    assert!(took >= Duration::from_millis(700), "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(fixture.refusal(), "authorization unavailable");
}

#[tokio::test]
async fn without_a_live_permission_nothing_is_repeated() {
    for ended in [false, true] {
        let (mut fixture, script) = stream("first", |_| Meets::Refused).await;
        fixture.stream_mut().authorized_until = ended.then(Instant::now);
        fixture.renew().await;
        assert_eq!(fixture.refusal(), "authorization unavailable");
        assert_eq!(script.reads.load(Ordering::Acquire), 1);
    }
}

#[tokio::test]
async fn the_read_for_a_unary_echo_is_not_repeated() {
    let mut admitted = unary_challenge_freshness_tests::admitted_six_seconds_ago().await;
    let session = &admitted.actor.sessions[&admitted.key.scope()];
    let script = script(
        admitted.grant.clone(),
        session.owner.clone(),
        session.identity.clone(),
        |_| Meets::Refused,
    );
    admitted.actor.catalog = script.clone();
    let Command::ChallengeAuthorized { result, .. } =
        unary_challenge_freshness_tests::challenge(&mut admitted).await
    else {
        panic!("expected the challenge's authorization result");
    };
    assert!(result.is_err());
    assert_eq!(script.reads.load(Ordering::Acquire), 1);
}

/// What was written before a clean close is still held by the exit.
#[tokio::test]
async fn a_cleanly_closed_stream_keeps_its_renewal() {
    let (mut fixture, script) =
        stream("closed", |read| [Meets::Reset, Meets::Valid][read.min(1)]).await;
    fixture.write(b"the last record");
    fixture.close_cleanly();
    fixture.renew().await;
    assert_eq!(fixture.confirmed(), ["renewal"]);
    assert_eq!(script.reads.load(Ordering::Acquire), 2);
}

#[tokio::test]
async fn repeats_wait_for_a_turn_and_no_longer_than_the_limit() {
    let (mut fixture, script) =
        stream("turns", |read| [Meets::Reset, Meets::Valid][read.min(1)]).await;
    let turns = Arc::clone(&fixture.actor.renewal_repeat_turns);
    let all = u32::try_from(REPEATS_IN_FLIGHT).expect("a small number");
    let _taken = turns.acquire_many(all).await.expect("every turn");
    fixture.permission_ends_in(Duration::from_millis(300));
    fixture.renew().await;
    assert_eq!(fixture.refusal(), "authorization unavailable");
    assert_eq!(script.reads.load(Ordering::Acquire), 1);
}

#[tokio::test]
async fn shutdown_ends_the_repeats() {
    let (mut fixture, _script) = stream("shutdown", |read| {
        [Meets::Reset, Meets::Silence][read.min(1)]
    })
    .await;
    fixture.actor.options.challenge_interval = Duration::from_secs(5);
    fixture.permission_ends_in(Duration::from_secs(60));
    fixture.challenge("renewal");
    tokio::time::sleep(Duration::from_millis(200)).await;
    fixture.actor.options.shutdown.cancel();
    let joined = async { while fixture.actor.background_tasks.join_next().await.is_some() {} };
    tokio::time::timeout(Duration::from_secs(1), joined)
        .await
        .expect("they end at once");
}

#[async_trait]
impl Catalog for Script {
    async fn authorize_device_challenge(
        &self,
        _principal: &AuthenticatedConsumer,
        _device_id: Uuid,
        _service_id: Uuid,
        _spki_fingerprint: &str,
        read_started_at: DateTime<Utc>,
        _at: DateTime<Utc>,
    ) -> Result<Option<DeviceChallengeSnapshot>> {
        // Redis refuses a read that began long ago, so each has its own start.
        assert!(Utc::now() - read_started_at < chrono::Duration::seconds(1));
        self.read().await
    }

    async fn authorize(
        &self,
        _principal: &AuthenticatedConsumer,
        _device_id: Uuid,
        _service_id: Uuid,
        _read_started_at: DateTime<Utc>,
        _at: DateTime<Utc>,
    ) -> Result<Option<GrantSnapshot>> {
        unreachable!()
    }

    async fn resolve_device(
        &self,
        _spki: &str,
        _at: DateTime<Utc>,
    ) -> Result<Option<DeviceIdentity>> {
        unreachable!()
    }

    async fn resolve_consumer(
        &self,
        _issuer: &str,
        _subject: &str,
        _tenant: Option<Uuid>,
    ) -> Result<Option<AuthenticatedConsumer>> {
        unreachable!()
    }

    async fn list_devices_filtered(
        &self,
        _principal: &AuthenticatedConsumer,
        _filter: &DeviceListFilter,
        _at: DateTime<Utc>,
    ) -> Result<Vec<DeviceSummary>> {
        unreachable!()
    }

    async fn upsert_grant(&self, _spec: &GrantSpec) -> Result<GrantSnapshot> {
        unreachable!()
    }

    async fn revoke_grant(
        &self,
        _tenant: Uuid,
        _principal: Uuid,
        _device: Uuid,
        _service: Uuid,
        _at: DateTime<Utc>,
    ) -> Result<u64> {
        unreachable!()
    }

    async fn revoke_device(&self, _tenant: Uuid, _device: Uuid, _at: DateTime<Utc>) -> Result<u64> {
        unreachable!()
    }

    async fn revoke_credential(
        &self,
        _tenant: Uuid,
        _device: Uuid,
        _credential: Uuid,
        _at: DateTime<Utc>,
    ) -> Result<u64> {
        unreachable!()
    }

    async fn seed_fixture(&self, _fixture: &CatalogFixture) -> Result<()> {
        unreachable!()
    }

    async fn claim_owner(&self, _request: &OwnerClaimRequest) -> Result<OwnerClaim> {
        unreachable!()
    }

    async fn renew_owner(&self, _token: &OwnerToken, _expires_at: DateTime<Utc>) -> Result<bool> {
        unreachable!()
    }

    async fn release_owner(&self, _token: &OwnerToken) -> Result<bool> {
        unreachable!()
    }

    async fn current_owner(
        &self,
        _tenant: Uuid,
        _device: Uuid,
        _at: DateTime<Utc>,
    ) -> Result<Option<OwnerClaim>> {
        unreachable!()
    }

    async fn issue_attachment_ticket(
        &self,
        _request: &AttachmentTicketIssueRequest,
    ) -> Result<AttachmentTicket> {
        unreachable!()
    }

    async fn consume_attachment_ticket(
        &self,
        _request: &AttachmentTicketConsumeRequest,
    ) -> Result<ConsumedAttachmentTicket> {
        unreachable!()
    }

    async fn read_signed_membership(&self) -> Result<Option<SignedMembershipRecord>> {
        unreachable!()
    }

    async fn establish_node_fence(&self, _boot: &RelayBeacon, _ttl: Duration) -> Result<()> {
        unreachable!()
    }

    async fn refresh_node_fence(
        &self,
        _boot: &RelayBeacon,
        _ttl: Duration,
    ) -> Result<NodeFenceState> {
        unreachable!()
    }

    async fn read_node_fence(&self, _boot: &RelayBeacon) -> Result<NodeFenceState> {
        unreachable!()
    }

    async fn clear_node_fence(&self, _boot: &RelayBeacon) -> Result<bool> {
        unreachable!()
    }
}
