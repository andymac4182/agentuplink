//! Task row E1-27: an authorization refresh for a record stream the relay
//! ended with its own clean FIN is evaluated on its merits.
//!
//! The connector holds every frame that arrives during a refresh round trip
//! behind the outstanding challenge.  A consumer that writes and then closes
//! inside that round trip leaves its records and the relay's FIN held there;
//! refusing the challenge as `stream closed` made the connector drop them
//! undispatched.  These tests drive the owner actor through both orders --
//! the close landing while the catalog read is outstanding, and the challenge
//! arriving after the close -- and through every refusal an open stream
//! gives, on an open stream and on a cleanly closed one, so the two cannot
//! drift apart.
//!
//! Every step is a direct call on the actor: no timer, no sleep.

use std::{
    collections::BTreeSet,
    time::{Duration as StdDuration, Instant},
};

use chrono::{Duration, Utc};
use tokio::sync::{mpsc, oneshot};
use tunnel_catalog::{
    AuthenticatedConsumer, DeviceIdentity, GrantSnapshot, OwnerClaim, PermissionSet,
};
use tunnel_protocol::{
    AuthorizationChallenge, ControlMessage,
    control::AUTHORIZATION_INVALIDATED_STREAM_CLOSED,
    frame::{Frame, FrameKind},
};
use uuid::Uuid;

use super::{
    CarrierKey, ChallengeAuthorizationResult, CleanCloseRefresh, ControlOutbound, DataCarrier,
    DataOutbound, DeviceChallenge, EchoOutcome, PeerAdmissionAtClose, RelayActor, SessionIdentity,
    SessionKey, StreamAdmissionReply, StreamTerminalCause,
    stream_identity_tests::admitted_control_actor, wire,
};

const EPOCH: u64 = 1;
const GENERATION: u64 = 1;

pub(super) struct Fixture {
    pub(super) actor: RelayActor,
    pub(super) key: SessionKey,
    carrier: CarrierKey,
    control_rx: mpsc::Receiver<ControlOutbound>,
    data_rx: mpsc::Receiver<DataOutbound>,
    pub(super) identity: DeviceIdentity,
    pub(super) grant: GrantSnapshot,
    service_id: Uuid,
    stream_id: u64,
    operation_id: String,
    /// The waiters of the records written so far; kept so each stays open.
    writes: Vec<oneshot::Receiver<Result<Vec<u8>, EchoOutcome>>>,
}

/// What the catalog read for one challenge returns.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Read {
    /// Everything still valid: an open stream is confirmed.
    Valid,
    /// The grant was revoked: the catalog returns none.
    GrantRevoked,
    /// The grant snapshot the catalog returns has expired.
    GrantExpired,
    /// The grant was replaced by a newer revision.
    GrantRevisionChanged,
    /// The catalog returns a grant of another tenant.
    OtherTenant,
    /// The device credential was revoked.
    CredentialRevoked,
    /// The device credential expired.
    CredentialExpired,
    /// The device was disabled.
    DeviceDisabled,
    /// Another relay owns the device now.
    OwnerFenced,
    /// No owner claim is held at all.
    OwnerMissing,
    /// The consumer's token expired after the challenge was sent.
    TokenExpired,
    /// The catalog could not be read.
    CatalogUnavailable,
    /// The challenge's own freshness window passed.
    WindowLapsed,
}

impl Read {
    const REFUSED: [Self; 12] = [
        Self::GrantRevoked,
        Self::GrantExpired,
        Self::GrantRevisionChanged,
        Self::OtherTenant,
        Self::CredentialRevoked,
        Self::CredentialExpired,
        Self::DeviceDisabled,
        Self::OwnerFenced,
        Self::OwnerMissing,
        Self::TokenExpired,
        Self::CatalogUnavailable,
        Self::WindowLapsed,
    ];

    /// The reason the relay gives, identical on an open and a cleanly closed
    /// stream.
    const fn reason(self) -> &'static str {
        match self {
            Self::Valid => "",
            Self::GrantRevoked => "grant unavailable",
            Self::GrantExpired
            | Self::GrantRevisionChanged
            | Self::OtherTenant
            | Self::CredentialRevoked
            | Self::CredentialExpired
            | Self::DeviceDisabled
            | Self::OwnerFenced => "authorization changed",
            Self::OwnerMissing => "owner unavailable",
            Self::TokenExpired => "authorization expired",
            Self::CatalogUnavailable => "authorization unavailable",
            Self::WindowLapsed => "authorization stale",
        }
    }
}

impl Fixture {
    /// One M2 session with one admitted echo stream whose authorization was
    /// confirmed once, so the relay dispatches records on it.
    pub(super) async fn new(label: &str) -> Self {
        let now = Utc::now();
        let tenant_id = Uuid::from_u128(0xE127_0001);
        let device_id = Uuid::from_u128(0xE127_0002);
        let principal_id = Uuid::from_u128(0xE127_0003);
        let service_id = Uuid::from_u128(0xE127_0004);
        let identity = DeviceIdentity {
            tenant_id,
            device_id,
            owner_user_id: principal_id,
            credential_id: Uuid::from_u128(0xE127_0005),
            spki_fingerprint: "e1-27-synthetic-spki".to_owned(),
            credential_not_before: now - Duration::minutes(1),
            expires_at: now + Duration::minutes(5),
            credential_revoked_at: None,
            device_active: true,
            credential_active: true,
            device_version: 1,
            owner_epoch: EPOCH,
            last_seen_at: Some(now),
        };
        let grant = GrantSnapshot {
            tenant_id,
            principal_id,
            device_id,
            service_id,
            revision: 7,
            permissions: PermissionSet {
                operations: BTreeSet::from(["echo:invoke".to_owned()]),
            },
            constraints: serde_json::json!({}),
            valid_until: now + Duration::minutes(5),
            read_started_at: now,
        };
        let key = SessionKey::new(SessionIdentity {
            tenant_id,
            device_id,
            session_id: format!("e1-27-{label}"),
            epoch: EPOCH,
        });
        let (mut actor, registration) = admitted_control_actor(identity.clone(), key.clone());
        let (data_tx, data_rx) = mpsc::channel(actor.options.limits.max_queue_messages);
        let carrier = CarrierKey {
            session: key.clone(),
            generation: GENERATION,
            connection_id: "e1-27-data".to_owned(),
        };
        let session = actor.sessions.get_mut(&key.scope()).expect("session");
        session.profile = super::RuntimeProfile::M2;
        session.generation = GENERATION;
        session.connection_id = carrier.connection_id.clone();
        session.active_carrier = Some(DataCarrier {
            disconnecting: Default::default(),
            context: carrier.context(),
            tx: data_tx,
        });
        let (open_tx, open_rx) = oneshot::channel();
        actor.open_echo_stream(
            AuthenticatedConsumer {
                tenant_id,
                principal_id,
            },
            device_id,
            service_id,
            grant.clone(),
            now + Duration::minutes(5),
            open_tx,
        );
        let admitted = open_rx.await.expect("open reply").expect("admitted");
        let mut fixture = Self {
            actor,
            key,
            carrier,
            control_rx: registration.rx,
            data_rx,
            identity,
            grant,
            service_id,
            stream_id: admitted.stream_id,
            operation_id: admitted.operation_id.clone(),
            writes: Vec::new(),
        };
        assert!(
            matches!(fixture.control().as_slice(), [ControlMessage::Open(_)]),
            "exactly one OPEN precedes the first challenge"
        );
        // The first confirmation, as every stream gets before any record.
        fixture.challenge("first");
        fixture.answer("first", Read::Valid);
        assert_eq!(
            fixture.confirmed(),
            ["first"],
            "the stream starts confirmed"
        );
        assert!(fixture.stream().authorized_until.is_some());
        fixture
    }

    pub(super) fn stream(&self) -> &super::M2Stream {
        &self.actor.sessions[&self.key.scope()].streams[&self.stream_id]
    }

    pub(super) fn stream_mut(&mut self) -> &mut super::M2Stream {
        self.actor
            .sessions
            .get_mut(&self.key.scope())
            .expect("session")
            .streams
            .get_mut(&self.stream_id)
            .expect("stream")
    }

    fn control(&mut self) -> Vec<ControlMessage> {
        let mut messages = Vec::new();
        while let Ok(item) = self.control_rx.try_recv() {
            if let ControlOutbound::Text(mut text) = item {
                messages.push(wire::parse_control(text.as_bytes()).expect("control decodes"));
                text.release();
            }
        }
        messages
    }

    /// The challenge ids confirmed since the last drain; panics on anything
    /// else on the control socket.
    pub(super) fn confirmed(&mut self) -> Vec<String> {
        self.control()
            .into_iter()
            .map(|message| match message {
                ControlMessage::AuthorizationConfirmed(confirmed) => {
                    assert_eq!(confirmed.stream_id, self.stream_id);
                    assert!((1..=5_000).contains(&confirmed.remaining_ms));
                    confirmed.challenge_id
                }
                other => panic!("expected only confirmations, got {other:?}"),
            })
            .collect()
    }

    /// The `(challenge id, reason)` of every refusal since the last drain;
    /// panics on anything else on the control socket, a confirmation above
    /// all.
    pub(super) fn refused(&mut self) -> Vec<(String, String)> {
        self.control()
            .into_iter()
            .map(|message| match message {
                ControlMessage::AuthorizationInvalidated(invalidated) => {
                    assert_eq!(invalidated.stream_id, self.stream_id);
                    (invalidated.challenge_id, invalidated.reason)
                }
                other => panic!("expected only refusals, got {other:?}"),
            })
            .collect()
    }

    fn frames(&mut self) -> Vec<FrameKind> {
        let mut kinds = Vec::new();
        while let Ok(item) = self.data_rx.try_recv() {
            if let DataOutbound::Binary(mut bytes) = item {
                let frame = Frame::decode(bytes.as_slice()).expect("relay frame decodes");
                bytes.release();
                assert_eq!(frame.stream_id, self.stream_id);
                kinds.push(frame.kind);
            }
        }
        kinds
    }

    /// The device's challenge reaches the relay.
    pub(super) fn challenge(&mut self, challenge_id: &str) {
        let challenge = AuthorizationChallenge::new(
            format!("message-{challenge_id}"),
            self.key.session_id.clone(),
            self.key.epoch,
            self.stream_id,
            challenge_id,
            format!("nonce-{challenge_id}"),
            self.service_id.to_string(),
            wire::permission_digest(&self.grant, &self.service_id.to_string()),
            self.grant.revision,
        );
        self.actor
            .begin_device_challenge(self.key.clone(), challenge);
    }

    /// The catalog read for `challenge_id` returns `read`.
    fn answer(&mut self, challenge_id: &str, read: Read) {
        let now = Utc::now();
        let mono = Instant::now();
        let mut current = self.grant.clone();
        let mut identity = self.identity.clone();
        let mut owner = self.actor.sessions[&self.key.scope()].owner.clone();
        match read {
            Read::GrantExpired => current.valid_until = now - Duration::seconds(1),
            Read::GrantRevisionChanged => current.revision += 1,
            Read::OtherTenant => current.tenant_id = Uuid::from_u128(0xE127_00FF),
            Read::CredentialRevoked => identity.credential_revoked_at = Some(now),
            Read::CredentialExpired => identity.expires_at = now - Duration::seconds(1),
            Read::DeviceDisabled => identity.device_active = false,
            Read::OwnerFenced => owner.boot_id = "another-relay-boot".to_owned(),
            Read::TokenExpired => {
                self.stream_mut().consumer_expires_at = now - Duration::seconds(1);
            }
            _ => {}
        }
        let result: ChallengeAuthorizationResult = if read == Read::CatalogUnavailable {
            Err("synthetic catalog outage".to_owned())
        } else {
            Ok((
                (read != Read::GrantRevoked).then_some(current),
                (read != Read::OwnerMissing).then_some(OwnerClaim {
                    token: owner,
                    lease_expires_at: now + Duration::minutes(1),
                }),
                Some(identity),
                Some(mono + StdDuration::from_secs(60)),
            ))
        };
        let challenge = DeviceChallenge {
            message_id: format!("message-{challenge_id}"),
            stream_id: self.stream_id,
            service_id: self.service_id.to_string(),
            challenge_id: challenge_id.to_owned(),
            nonce: format!("nonce-{challenge_id}"),
            permission_digest: wire::permission_digest(&self.grant, &self.service_id.to_string()),
            grant_revision: self.grant.revision,
            received_at: if read == Read::WindowLapsed {
                mono - StdDuration::from_secs(3)
            } else {
                mono
            },
            lifetime: StdDuration::from_secs(2),
        };
        self.actor
            .finish_stream_challenge(self.key.clone(), challenge, result);
    }

    /// The consumer writes one record, which the relay dispatches under its
    /// confirmed authorization.
    pub(super) fn write(&mut self, body: &[u8]) {
        let (tx, rx) = oneshot::channel();
        self.actor.write_echo_stream(
            self.key.clone(),
            self.stream_id,
            self.operation_id.clone(),
            body.to_vec(),
            tx,
        );
        self.writes.push(rx);
        assert_eq!(
            self.frames(),
            [FrameKind::Data],
            "the record is on the wire to the device"
        );
    }

    /// The consumer closes: the relay ends the stream with its own FIN.
    pub(super) fn close_cleanly(&mut self) {
        let operation_id = self.operation_id.clone();
        self.actor
            .close_echo_stream(&self.key.clone(), self.stream_id, &operation_id);
        assert_eq!(self.frames(), [FrameKind::Fin], "the relay's FIN is queued");
        let stream = self.stream();
        assert!(stream.terminal && !stream.terminal_fin_failure);
        assert_eq!(stream.authorization_failure_code, None);
        assert_eq!(stream.clean_close, CleanCloseRefresh::Offered);
    }

    /// A cleanly closed stream is left exactly as its close left it: no FIN
    /// debt, no failure marker, nothing in flight.
    fn assert_tombstone_untouched(&self, context: &str) {
        let stream = self.stream();
        assert!(stream.terminal, "{context}");
        assert!(!stream.terminal_fin_failure, "{context}: no FIN debt");
        assert_eq!(stream.authorization_failure_code, None, "{context}");
        assert!(!stream.authorization_in_flight, "{context}");
        assert_eq!(stream.authorization_deadline_ms, None, "{context}");
        assert_eq!(stream.pending_terminal, None, "{context}");
    }
}

impl Fixture {
    fn queue_two_records(&mut self) {
        for byte in [11, 22] {
            let (response, waiter) = oneshot::channel();
            self.actor.write_echo_stream(
                self.key.clone(),
                self.stream_id,
                self.operation_id.clone(),
                vec![byte],
                response,
            );
            self.writes.push(waiter);
        }
    }

    fn assert_two_requests_in_order(&mut self) {
        assert_eq!(self.stream().pending_record_bytes, 0);
        assert_eq!(self.stream().response_records.len(), 2);
        for (sequence, byte) in [(1, 11), (2, 22)] {
            let DataOutbound::Binary(mut bytes) = self.data_rx.try_recv().unwrap() else {
                panic!("expected request DATA")
            };
            let frame = Frame::decode(bytes.as_slice()).unwrap();
            bytes.release();
            assert_eq!(frame.stream_id, self.stream_id);
            assert_eq!(frame.sequence, sequence);
            assert_eq!(frame.payload, [0, 0, 0, 1, byte]);
        }
        assert!(self.frames().is_empty());
    }
}

#[tokio::test]
async fn a_grant_expiring_after_head_selection_preserves_the_fifo() {
    let mut fixture = Fixture::new("retry-expiry").await;
    let budget = fixture.actor.sessions[&fixture.key.scope()]
        .queue_budget
        .clone();
    let initial = budget.current();
    let tx = fixture.actor.sessions[&fixture.key.scope()]
        .data_tx()
        .unwrap()
        .clone();
    let slots = tx.try_reserve_many(tx.capacity()).unwrap();
    fixture.queue_two_records();
    drop(slots);
    assert_eq!(budget.current(), initial + 2);
    // Advance across the grant boundary between preflight and publication
    // directly, without racing the clock in the test.
    fixture.stream_mut().authorized_until = Some(Instant::now());
    assert!(
        fixture
            .actor
            .retry_pending_head(&fixture.key, fixture.stream_id)
    );
    assert!(fixture.frames().is_empty());
    assert_eq!(budget.current(), initial + 2);
    assert_eq!(fixture.stream().pending_records.len(), 2);
    assert_eq!(
        fixture
            .stream()
            .pending_records
            .front()
            .unwrap()
            .0
            .as_slice(),
        [11]
    );
    fixture.challenge("refresh");
    fixture.answer("refresh", Read::Valid);
    assert_eq!(fixture.confirmed(), ["refresh"]);
    fixture.assert_two_requests_in_order();
}

#[tokio::test]
async fn confirmed_echo_records_stay_in_order_if_the_writer_blocks_again() {
    for blocked in [false, true] {
        let mut fixture = Fixture::new("pending-batch").await;
        fixture.challenge("refresh");
        fixture.stream_mut().authorized_until = None;
        let tx = fixture.actor.sessions[&fixture.key.scope()]
            .data_tx()
            .unwrap()
            .clone();
        let slots = blocked.then(|| tx.try_reserve_many(tx.capacity()).unwrap());
        fixture.queue_two_records();
        assert_eq!(fixture.stream().pending_record_bytes, 2);
        assert!(fixture.frames().is_empty());
        fixture.answer("refresh", Read::Valid);
        assert_eq!(fixture.confirmed(), ["refresh"]);
        if blocked {
            assert_eq!(fixture.stream().pending_records.len(), 2);
            assert_eq!(fixture.stream().pending_record_bytes, 2);
            assert!(fixture.frames().is_empty());
            drop(slots);
            fixture.actor.retry_writer_held_http_for(&fixture.key);
        }
        fixture.assert_two_requests_in_order();
    }
}

/// The consumer writes a record and closes while the device's refresh is at
/// the catalog.  The device holds the record and the FIN behind that refresh,
/// so the relay must answer it on its merits: confirmed.
#[tokio::test]
async fn e1_27_a_refresh_outstanding_at_a_clean_close_is_confirmed_on_its_merits() {
    let mut fixture = Fixture::new("during").await;
    fixture.challenge("refresh");
    assert!(fixture.stream().authorization_in_flight);
    fixture.write(b"the last record");
    fixture.close_cleanly();
    assert!(fixture.control().is_empty(), "nothing is answered yet");

    fixture.answer("refresh", Read::Valid);
    assert_eq!(fixture.confirmed(), ["refresh"]);
    fixture.assert_tombstone_untouched("confirmed");
    assert_eq!(fixture.stream().clean_close, CleanCloseRefresh::Offered);
    assert!(fixture.frames().is_empty(), "the relay sends nothing more");
}

/// The other order: the record and the FIN left before the device's refresh
/// reached the relay.  The challenge is read from the catalog, not refused.
#[tokio::test]
async fn e1_27_a_refresh_that_arrives_after_a_clean_close_is_read_and_confirmed() {
    let mut fixture = Fixture::new("after").await;
    fixture.write(b"the last record");
    fixture.close_cleanly();

    fixture.challenge("refresh");
    assert!(
        fixture.control().is_empty(),
        "the challenge is not answered before its catalog read"
    );
    {
        let stream = fixture.stream();
        assert!(stream.authorization_in_flight);
        assert_eq!(stream.challenge_id.as_deref(), Some("refresh"));
    }
    // One read a stream: a second challenge meanwhile is not read again.
    fixture.challenge("impatient");
    assert!(fixture.control().is_empty());
    assert_eq!(fixture.stream().challenge_id.as_deref(), Some("refresh"));

    fixture.answer("refresh", Read::Valid);
    assert_eq!(fixture.confirmed(), ["refresh"]);
    fixture.assert_tombstone_untouched("confirmed");
}

/// Revocation, expiry, tenant scope and owner fencing: every read an open
/// stream's refresh is refused for is refused for a cleanly closed stream
/// too, with the same reason, in both orders -- and never confirmed.
#[tokio::test]
async fn e1_27_a_cleanly_closed_stream_refuses_exactly_what_an_open_stream_refuses() {
    #[derive(Clone, Copy, Debug)]
    enum Order {
        Open,
        ClosedDuringTheRead,
        ClosedBeforeTheChallenge,
    }
    for read in Read::REFUSED {
        for order in [
            Order::Open,
            Order::ClosedDuringTheRead,
            Order::ClosedBeforeTheChallenge,
        ] {
            let context = format!("{read:?} / {order:?}");
            let mut fixture = Fixture::new("refused").await;
            fixture.write(b"the last record");
            match order {
                Order::Open => fixture.challenge("refresh"),
                Order::ClosedDuringTheRead => {
                    fixture.challenge("refresh");
                    fixture.close_cleanly();
                }
                Order::ClosedBeforeTheChallenge => {
                    fixture.close_cleanly();
                    fixture.challenge("refresh");
                }
            }
            assert!(fixture.control().is_empty(), "{context}");
            fixture.answer("refresh", read);
            assert_eq!(
                fixture.refused(),
                [("refresh".to_owned(), read.reason().to_owned())],
                "{context}: refused, with the open stream's reason"
            );
            if matches!(order, Order::Open) {
                // The control: the open stream takes the ordinary
                // invalidation and is never offered a clean-close refresh.
                let stream = fixture.stream();
                assert!(stream.terminal && stream.terminal_fin_failure, "{context}");
                assert_eq!(stream.clean_close, CleanCloseRefresh::Withdrawn);
                continue;
            }
            assert_eq!(
                fixture.stream().clean_close,
                CleanCloseRefresh::Withdrawn,
                "{context}: a refused refresh ends the offer"
            );
            fixture.assert_tombstone_untouched(&context);
            // Final: even a read that would now succeed is not made.
            fixture.challenge("again");
            assert_eq!(
                fixture.refused(),
                [(
                    "again".to_owned(),
                    AUTHORIZATION_INVALIDATED_STREAM_CLOSED.to_owned()
                )],
                "{context}"
            );
            assert!(!fixture.stream().authorization_in_flight, "{context}");
        }
    }
}

/// A token that had already expired when the consumer closed is recorded as
/// an expiry at the close, and that stream is never offered a refresh.
#[tokio::test]
async fn e1_27_a_stream_whose_token_expired_by_its_close_is_not_offered() {
    let mut fixture = Fixture::new("expired-at-close").await;
    fixture.write(b"the last record");
    fixture.stream_mut().consumer_expires_at = Utc::now() - Duration::seconds(1);
    let operation_id = fixture.operation_id.clone();
    fixture
        .actor
        .close_echo_stream(&fixture.key.clone(), fixture.stream_id, &operation_id);
    assert_eq!(fixture.frames(), [FrameKind::Fin]);
    assert_eq!(
        fixture.stream().authorization_failure_code,
        Some("AUTHORIZATION_EXPIRED")
    );
    assert_eq!(fixture.stream().clean_close, CleanCloseRefresh::Withdrawn);

    fixture.challenge("refresh");
    assert_eq!(
        fixture.refused(),
        [(
            "refresh".to_owned(),
            AUTHORIZATION_INVALIDATED_STREAM_CLOSED.to_owned()
        )]
    );
    assert!(!fixture.stream().authorization_in_flight);
}

/// A stream closed before its first confirmation never had a record
/// dispatched on it, so the device holds nothing to lose: its initial
/// challenge is refused as before, without a catalog read.  (The in-flight
/// order is `terminal_stream_challenge_resolution_is_answered_to_the_connector`.)
#[tokio::test]
async fn e1_27_a_stream_closed_before_its_first_confirmation_is_not_offered() {
    let mut fixture = Fixture::new("unconfirmed").await;
    // As a freshly admitted stream: never confirmed.
    fixture.stream_mut().authorized_until = None;
    let operation_id = fixture.operation_id.clone();
    fixture
        .actor
        .close_echo_stream(&fixture.key.clone(), fixture.stream_id, &operation_id);
    assert_eq!(fixture.frames(), [FrameKind::Fin]);
    assert_eq!(fixture.stream().clean_close, CleanCloseRefresh::Withdrawn);

    fixture.challenge("initial");
    assert_eq!(
        fixture.refused(),
        [(
            "initial".to_owned(),
            AUTHORIZATION_INVALIDATED_STREAM_CLOSED.to_owned()
        )]
    );
    assert!(!fixture.stream().authorization_in_flight);
}

/// A FIN the relay could not publish is not a clean close.
#[tokio::test]
async fn e1_27_a_close_whose_fin_was_not_published_is_not_offered() {
    let mut fixture = Fixture::new("unpublished").await;
    fixture.write(b"the last record");
    fixture
        .actor
        .sessions
        .get_mut(&fixture.key.scope())
        .expect("session")
        .active_carrier = None;
    let operation_id = fixture.operation_id.clone();
    fixture
        .actor
        .close_echo_stream(&fixture.key.clone(), fixture.stream_id, &operation_id);
    assert!(fixture.stream().terminal && fixture.stream().terminal_fin_failure);
    assert_eq!(fixture.stream().clean_close, CleanCloseRefresh::Withdrawn);

    fixture.challenge("refresh");
    assert_eq!(
        fixture.refused(),
        [(
            "refresh".to_owned(),
            AUTHORIZATION_INVALIDATED_STREAM_CLOSED.to_owned()
        )]
    );
}

/// The bound: once the connector's own terminal frame for the stream has
/// arrived it holds nothing more, and a refresh is refused as before -- both
/// one that arrives afterwards and one whose read was outstanding.
#[tokio::test]
async fn e1_27_the_offer_ends_with_the_connectors_terminal_frame() {
    for (outstanding, reset) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut fixture = Fixture::new("connector-fin").await;
        fixture.write(b"the last record");
        fixture.close_cleanly();
        if outstanding {
            fixture.challenge("refresh");
        }
        // The connector's own FIN.  It acknowledges the record (sequence 1)
        // but not yet the relay's FIN (sequence 2), so the owner cannot
        // forget the stream and the tombstone is still there to be asked.
        // A RESET ends it exactly as a FIN does: the connector has
        // discarded what it held.
        let fin = if reset {
            Frame::reset(
                EPOCH,
                GENERATION,
                fixture.stream_id,
                1,
                1,
                tunnel_protocol::reset_reason::CANCELLED,
            )
        } else {
            Frame::fin(EPOCH, GENERATION, fixture.stream_id, 1, 1)
        }
        .encode()
        .expect("connector terminal encodes");
        fixture
            .actor
            .inbound_data(fixture.carrier.clone(), fin)
            .await;
        assert!(
            fixture
                .actor
                .sessions
                .get(&fixture.key.scope())
                .is_some_and(|session| session.streams.contains_key(&fixture.stream_id)),
            "outstanding={outstanding} reset={reset}: the connector's terminal is accepted"
        );
        assert_eq!(
            fixture.stream().clean_close,
            CleanCloseRefresh::Withdrawn,
            "outstanding={outstanding} reset={reset}"
        );
        if outstanding {
            fixture.answer("refresh", Read::Valid);
        } else {
            fixture.challenge("refresh");
        }
        let refused: Vec<_> = fixture
            .control()
            .into_iter()
            .filter_map(|message| match message {
                ControlMessage::AuthorizationInvalidated(invalidated) => {
                    Some((invalidated.challenge_id, invalidated.reason))
                }
                ControlMessage::AuthorizationConfirmed(confirmed) => {
                    panic!("outstanding={outstanding}: confirmed {confirmed:?}")
                }
                // The owner's STREAM_FORGET for the settled stream.
                _ => None,
            })
            .collect();
        assert_eq!(
            refused,
            [(
                "refresh".to_owned(),
                AUTHORIZATION_INVALIDATED_STREAM_CLOSED.to_owned()
            )],
            "outstanding={outstanding}"
        );
    }
}

/// A challenge that does not match the stream's frozen identity is refused
/// on a cleanly closed stream as on an open one, without FIN debt.
#[tokio::test]
async fn e1_27_a_mismatched_challenge_on_a_cleanly_closed_stream_is_refused() {
    let mut fixture = Fixture::new("mismatch").await;
    fixture.write(b"the last record");
    fixture.close_cleanly();
    let challenge = AuthorizationChallenge::new(
        "message-mismatch",
        fixture.key.session_id.clone(),
        fixture.key.epoch,
        fixture.stream_id,
        "mismatch",
        "nonce-mismatch",
        fixture.service_id.to_string(),
        wire::permission_digest(&fixture.grant, &fixture.service_id.to_string()),
        fixture.grant.revision + 1,
    );
    fixture
        .actor
        .begin_device_challenge(fixture.key.clone(), challenge);
    assert_eq!(
        fixture.refused(),
        [("mismatch".to_owned(), "challenge mismatch".to_owned())]
    );
    assert_eq!(fixture.stream().clean_close, CleanCloseRefresh::Withdrawn);
    fixture.assert_tombstone_untouched("mismatch");
}

/// Which closes keep the offer, by typed cause and by the forwarding peer's
/// admission: only a consumer's own close does.  A close caused by lost peer
/// trust, a cancelled peer admission, a drain or any other relay-side cause
/// is answered `stream closed`, so a record that ingress forwarded gets the
/// explicit RESET it got before E1-27.
#[tokio::test]
async fn e1_27_only_a_consumers_close_keeps_the_offer() {
    use PeerAdmissionAtClose::{Cancelled, LiveOrLocal};
    use StreamTerminalCause as Cause;
    for (cause, peer_admission, kept) in [
        (None, LiveOrLocal, true),
        (Some(Cause::DelayedCredit), LiveOrLocal, true),
        (Some(Cause::PeerMembershipExpired), LiveOrLocal, false),
        (Some(Cause::PeerMembershipExpired), Cancelled, false),
        (Some(Cause::QueueExhausted), LiveOrLocal, false),
        (Some(Cause::PhysicalWriteTimeout), LiveOrLocal, false),
        (Some(Cause::AdmissionLeaseExpired), LiveOrLocal, false),
        (Some(Cause::PlannedDrain), LiveOrLocal, false),
        (None, Cancelled, false),
        (Some(Cause::DelayedCredit), Cancelled, false),
    ] {
        let context = format!("{cause:?} / {peer_admission:?}");
        let mut fixture = Fixture::new("cause").await;
        fixture.write(b"the last record");
        let operation_id = fixture.operation_id.clone();
        assert!(fixture.actor.close_echo_stream_from(
            &fixture.key.clone(),
            fixture.stream_id,
            &operation_id,
            cause,
            peer_admission,
        ));
        assert_eq!(
            fixture.frames(),
            [FrameKind::Fin],
            "{context}: the close is a FIN whatever its cause"
        );
        fixture.challenge("refresh");
        if kept {
            assert_eq!(
                fixture.stream().clean_close,
                CleanCloseRefresh::Offered,
                "{context}"
            );
            assert!(fixture.control().is_empty(), "{context}: read, not refused");
            fixture.answer("refresh", Read::Valid);
            assert_eq!(fixture.confirmed(), ["refresh"], "{context}");
        } else {
            assert_eq!(
                fixture.stream().clean_close,
                CleanCloseRefresh::Withdrawn,
                "{context}"
            );
            assert_eq!(
                fixture.refused(),
                [(
                    "refresh".to_owned(),
                    AUTHORIZATION_INVALIDATED_STREAM_CLOSED.to_owned()
                )],
                "{context}: refused without a catalog read"
            );
            assert!(!fixture.stream().authorization_in_flight, "{context}");
        }
    }
}

/// A planned drain names its cause at the drain itself, and the cleanup
/// guard of a forwarded stream reports a cancelled admission: both arrive
/// through the real command and cleanup paths, not only the direct call.
#[tokio::test]
async fn e1_27_a_drain_and_a_cancelled_admission_withdraw_the_offer_through_their_own_paths() {
    let mut fixture = Fixture::new("drain").await;
    fixture.write(b"the last record");
    let (response, closed) = oneshot::channel();
    fixture
        .actor
        .apply_terminal_command_during_drain(super::Command::CloseEchoStream {
            key: fixture.key.clone(),
            stream_id: fixture.stream_id,
            operation_id: fixture.operation_id.clone(),
            cause: None,
            peer_admission: PeerAdmissionAtClose::LiveOrLocal,
            response,
        });
    assert!(closed.await.expect("drain close answered"));
    assert_eq!(fixture.frames(), [FrameKind::Fin]);
    assert_eq!(fixture.stream().clean_close, CleanCloseRefresh::Withdrawn);

    let mut fixture = Fixture::new("guard").await;
    fixture.write(b"the last record");
    fixture
        .actor
        .handle_terminal_cleanup(super::TerminalCleanup::EchoStream {
            key: fixture.key.clone(),
            stream_id: fixture.stream_id,
            operation_id: fixture.operation_id.clone(),
            cause: None,
            peer_admission: PeerAdmissionAtClose::Cancelled,
        })
        .await;
    assert_eq!(fixture.frames(), [FrameKind::Fin]);
    assert_eq!(fixture.stream().clean_close, CleanCloseRefresh::Withdrawn);
    fixture.challenge("refresh");
    assert_eq!(
        fixture.refused(),
        [(
            "refresh".to_owned(),
            AUTHORIZATION_INVALIDATED_STREAM_CLOSED.to_owned()
        )]
    );

    // The control: the same cleanup with a live admission is a consumer
    // that went away, and keeps the offer.
    let mut fixture = Fixture::new("guard-live").await;
    fixture.write(b"the last record");
    fixture
        .actor
        .handle_terminal_cleanup(super::TerminalCleanup::EchoStream {
            key: fixture.key.clone(),
            stream_id: fixture.stream_id,
            operation_id: fixture.operation_id.clone(),
            cause: None,
            peer_admission: PeerAdmissionAtClose::LiveOrLocal,
        })
        .await;
    assert_eq!(fixture.frames(), [FrameKind::Fin]);
    assert_eq!(fixture.stream().clean_close, CleanCloseRefresh::Offered);
}

/// An `http-forward/1` or filesystem stream is never offered.  Today its
/// close before completion is a RESET, which already ends the offer; this
/// pins the stream-kind guard itself by presenting a confirmed raw stream
/// whose close is a FIN.
#[tokio::test]
async fn e1_27_a_raw_stream_is_never_offered() {
    let mut fixture = Fixture::new("raw").await;
    let mut grant = fixture.grant.clone();
    grant
        .permissions
        .operations
        .insert(crate::FS_SESSION_OPERATION.to_owned());
    let (open_tx, open_rx) = oneshot::channel();
    fixture.actor.open_consumer_stream(
        AuthenticatedConsumer {
            tenant_id: fixture.key.tenant_id,
            principal_id: grant.principal_id,
        },
        fixture.key.device_id,
        fixture.service_id,
        grant.clone(),
        Utc::now() + Duration::minutes(5),
        None,
        StreamAdmissionReply::Fs {
            response: open_tx,
            capabilities: "read,list".into(),
        },
    );
    let registration = open_rx.await.expect("reply").expect("filesystem admitted");
    let stream_id = registration.base.stream_id;
    let operation_id = registration.base.operation_id.clone();
    drop(fixture.control());
    {
        let stream = fixture
            .actor
            .sessions
            .get_mut(&fixture.key.scope())
            .expect("session")
            .streams
            .get_mut(&stream_id)
            .expect("stream");
        assert!(stream.http.is_some(), "a raw stream");
        stream
            .admission
            .apply(crate::actor::AdmissionEvent::Admitted);
        stream.authorized_until = Some(Instant::now() + StdDuration::from_secs(60));
        // Both directions finished, so its close is a FIN and only the
        // stream kind is left to end the offer.
        let http = stream.http.as_mut().expect("raw state");
        http.accept_fin();
        http.mark_local_fin();
        assert!(http.completed());
    }
    assert!(
        fixture
            .actor
            .close_echo_stream(&fixture.key.clone(), stream_id, &operation_id)
    );
    let stream = &fixture.actor.sessions[&fixture.key.scope()].streams[&stream_id];
    assert!(stream.terminal);
    assert_eq!(stream.clean_close, CleanCloseRefresh::Withdrawn);
    assert_eq!(stream.authorization_failure_code, None);

    let challenge = AuthorizationChallenge::new(
        "message-raw",
        fixture.key.session_id.clone(),
        fixture.key.epoch,
        stream_id,
        "raw",
        "nonce-raw",
        fixture.service_id.to_string(),
        wire::permission_digest(&grant, &fixture.service_id.to_string()),
        grant.revision,
    );
    fixture
        .actor
        .begin_device_challenge(fixture.key.clone(), challenge);
    let refused: Vec<_> = fixture
        .control()
        .into_iter()
        .filter_map(|message| match message {
            ControlMessage::AuthorizationInvalidated(invalidated) => {
                Some((invalidated.stream_id, invalidated.reason))
            }
            ControlMessage::AuthorizationConfirmed(confirmed) => {
                panic!("a raw stream was confirmed: {confirmed:?}")
            }
            _ => None,
        })
        .collect();
    assert_eq!(
        refused,
        [(
            stream_id,
            AUTHORIZATION_INVALIDATED_STREAM_CLOSED.to_owned()
        )]
    );
}

/// The cleanup guard of a forwarded stream reads its admission edge when it
/// fires: an edge cancelled for a reason other than expired trust leaves
/// the cause unclassified, as before, and still reports the lost admission.
#[tokio::test]
async fn e1_27_the_cleanup_guard_reports_a_cancelled_admission() {
    for cancelled in [true, false] {
        let fixture = Fixture::new("guard-edge").await;
        let (cleanup_tx, mut cleanup_rx) = mpsc::channel(super::TERMINAL_CLEANUP_BATCH);
        let dispatcher = super::TerminalCleanupDispatcher::new(cleanup_tx);
        let token = tokio_util::sync::CancellationToken::new();
        let admission = super::PeerAdmissionCancellation::from_token_with_deadline(
            token.clone(),
            Instant::now() + StdDuration::from_secs(60),
        );
        if cancelled {
            token.cancel();
        }
        drop(dispatcher.guard(
            super::TerminalCleanup::EchoStream {
                key: fixture.key.clone(),
                stream_id: fixture.stream_id,
                operation_id: fixture.operation_id.clone(),
                cause: None,
                peer_admission: PeerAdmissionAtClose::LiveOrLocal,
            },
            None,
            Some(admission),
        ));
        assert_eq!(
            cleanup_rx
                .try_recv()
                .expect("the guard enqueued its cleanup"),
            super::TerminalCleanup::EchoStream {
                key: fixture.key.clone(),
                stream_id: fixture.stream_id,
                operation_id: fixture.operation_id.clone(),
                cause: None,
                peer_admission: if cancelled {
                    PeerAdmissionAtClose::Cancelled
                } else {
                    PeerAdmissionAtClose::LiveOrLocal
                },
            },
            "cancelled={cancelled}"
        );
    }
}

/// Task row E1-31, the owner's half, with the E1-27 offer active.  The
/// stream was confirmed, the consumer closed it cleanly, and the device's
/// refresh is at the catalog -- the one state in which this owner would
/// answer on the merits.  The device's own terminal then arrives with the
/// relay's FIN acknowledged.  That ends the offer and completes the
/// STREAM_FORGET proof: the FORGET is published with the challenge
/// unanswered, and the read's late result, whatever it is, names a stream
/// this owner no longer holds and sends nothing.  The connector therefore
/// has to take a FORGET for a stream whose challenge is outstanding
/// (`release_input_withheld_from_a_forgotten_stream` in the client).
///
/// The older test of this name's case in `actor.rs` never confirms its
/// stream, so since E1-27 its close withdraws the offer at once; this is
/// the case with the offer live.
#[tokio::test]
async fn e1_31_the_owner_forgets_a_cleanly_closed_stream_whose_refresh_read_is_in_flight() {
    for late in [Read::Valid, Read::GrantRevoked, Read::CatalogUnavailable] {
        let mut fixture = Fixture::new("forget-unanswered").await;
        fixture.close_cleanly();
        fixture.challenge("refresh");
        {
            let stream = fixture.stream();
            assert!(
                stream.authorization_in_flight
                    && stream.clean_close == CleanCloseRefresh::Offered
                    && stream.challenge_id.as_deref() == Some("refresh"),
                "{late:?}: the control: the offer is active with a catalog read in flight"
            );
        }
        assert!(
            fixture.control().is_empty(),
            "{late:?}: the control: nothing is answered while the read is in flight"
        );

        // The device's own FIN, acknowledging the relay's FIN (sequence 1).
        let fin = Frame::fin(EPOCH, GENERATION, fixture.stream_id, 1, 1)
            .encode()
            .expect("connector FIN encodes");
        fixture
            .actor
            .inbound_data(fixture.carrier.clone(), fin)
            .await;

        let control = fixture.control();
        let forgets = control
            .iter()
            .filter(|message| {
                matches!(message, ControlMessage::StreamForget(forget)
                    if forget.stream_id == fixture.stream_id
                        && forget.operation_id == fixture.operation_id)
            })
            .count();
        assert_eq!(
            forgets, 1,
            "{late:?}: the owner publishes its STREAM_FORGET: {control:?}"
        );
        assert!(
            !control.iter().any(|message| matches!(
                message,
                ControlMessage::AuthorizationConfirmed(_)
                    | ControlMessage::AuthorizationInvalidated(_)
            )),
            "{late:?}: the challenge is unanswered at the FORGET: {control:?}"
        );
        assert!(
            !fixture.actor.sessions[&fixture.key.scope()]
                .streams
                .contains_key(&fixture.stream_id),
            "{late:?}: the owner reclaimed the stream"
        );

        // The catalog read returns after the FORGET.
        fixture.answer("refresh", late);
        let control = fixture.control();
        assert!(
            control.is_empty(),
            "{late:?}: a read that returns for a forgotten stream sends nothing: {control:?}"
        );
        assert!(
            fixture.actor.sessions.contains_key(&fixture.key.scope()),
            "{late:?}: the owner session is live"
        );
    }
}
