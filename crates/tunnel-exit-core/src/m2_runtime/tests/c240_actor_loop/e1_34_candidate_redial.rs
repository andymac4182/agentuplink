//! E1-34: a candidate refused with `429` or `503` before the upgrade is
//! redialled, through the real session loop and a real mTLS dial.
//!
//! The listener is the C240 candidate fixture answering a script.  It checks
//! the ticket on every request, so "the same ticket each time" is the
//! listener's own count of authorised requests against foreign ones.  The
//! timing bounds of the loop are proven on a paused clock beside the loop
//! (`candidate_redial::tests::dialling`); these tests prove what the session
//! does around it.
use super::*;

const WITHIN: Duration = Duration::from_secs(30);
/// Longer than any wait a one-second `Retry-After` can produce.
const PAST_THE_NAMED_DELAY: Duration = Duration::from_millis(1_500);

const REFUSE_503: Step = Step::Refuse {
    status: 503,
    retry_after_seconds: None,
};
/// A refusal whose wait is at least one second, so the test can act inside
/// it.
const REFUSE_AND_WAIT: Step = Step::Refuse {
    status: 503,
    retry_after_seconds: Some(1),
};

fn script(steps: &[Step]) -> Script {
    Script {
        steps: steps.to_vec(),
        ..Script::default()
    }
}

pub(super) fn prepare(remaining_ms: u64) -> ControlMessage {
    ControlMessage::RotatePrepare(RotatePrepare {
        message_id: "c240-prepare".to_owned(),
        reply_to: String::new(),
        attempt: Fixture::attempt(),
        attachment_purpose: Default::default(),
        attachment_ticket: "c240-synthetic-ticket".to_owned(),
        reconnect_credential: None,
        remaining_ms,
    })
}

pub(super) fn abort() -> ControlMessage {
    ControlMessage::RotateAbort(RotateAbort {
        message_id: "c240-abort".to_owned(),
        reply_to: String::new(),
        attempt: Fixture::attempt(),
        reason: "synthetic owner abort".to_owned(),
        remaining_ms: 10_000,
    })
}

pub(super) async fn until(what: &str, condition: impl Fn() -> bool) -> Proof {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        require!(Instant::now() < deadline, "timed out waiting for {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

pub(super) fn listener(fixture: &Fixture) -> (Arc<Script>, usize) {
    let candidate = fixture.candidate.as_ref().expect("candidate listener");
    (
        candidate.script.clone(),
        candidate.upgrades.load(Ordering::SeqCst),
    )
}

pub(super) fn dials(fixture: &Fixture) -> usize {
    listener(fixture).0.dials.load(Ordering::SeqCst)
}

pub(super) async fn aborted_reply(fixture: &Fixture) -> Proof<RotateAborted> {
    fixture
        .control
        .wait(|log| {
            log.iter().find_map(|wire| match wire {
                Wire::Control(message) => match message.as_ref() {
                    ControlMessage::RotateAborted(aborted) => Some(aborted.clone()),
                    _ => None,
                },
                _ => None,
            })
        })
        .await
}

/// Stop the session and join everything the fixture owns.  The C240
/// ownership check counts the carriers of its own scenarios, so it is not
/// applied here; a session that fails to stop is still an error.
pub(super) async fn stop(fixture: &mut Fixture) -> Proof {
    fixture.cancellation.cancel();
    let actor = match fixture.actor.take() {
        Some(mut actor) => match timeout(CLEANUP, &mut actor).await {
            Ok(joined) => joined
                .map_err(|e| e.to_string())
                .and_then(|result| result.map_err(|e| e.safe_message())),
            Err(_) => {
                actor.abort();
                let _ = actor.await;
                Err("actor cleanup timed out (aborted and joined)".to_owned())
            }
        },
        None => Ok(()),
    };
    let _ = fixture.control.join().await;
    let _ = fixture.data.join().await;
    let candidate = match &mut fixture.candidate {
        Some(candidate) => {
            // A candidate peer that the session closed has already ended.
            candidate.peer = None;
            candidate.finish().await
        }
        None => Ok(()),
    };
    combine(actor, candidate)
}

async fn run(
    steps: &[Step],
    dropping: bool,
    scenario: impl AsyncFnOnce(&mut Fixture) -> Proof,
) -> Proof {
    let mut fixture = Fixture::build(Some(script(steps)), dropping).await?;
    let outcome = match timeout(WITHIN, scenario(&mut fixture)).await {
        Ok(outcome) => outcome,
        Err(_) => Err("scenario exceeded its bound".to_owned()),
    };
    combine(outcome, stop(&mut fixture).await)
}

/// 503, then 429 naming a delay, then 503, then the upgrade.  The candidate
/// opens and the rotation carries on to real fences; the listener saw four
/// requests, every one with the attempt's ticket, and upgraded one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_candidate_is_redialled_with_the_same_ticket_until_it_opens() {
    run(
        &[
            REFUSE_503,
            Step::Refuse {
                status: 429,
                retry_after_seconds: Some(1),
            },
            REFUSE_503,
        ],
        false,
        async |fixture| {
            fixture.open(1).await?;
            // `freeze` sends ROTATE_PREPARE, takes the upgraded candidate and
            // drives the rotation to bilateral fences: it only returns when
            // the session accepted the candidate the redial produced.
            fixture.freeze().await?;
            let (script, upgrades) = listener(fixture);
            require!(
                script.dials.load(Ordering::SeqCst) == 4,
                "the listener saw {} authorised requests, not 4",
                script.dials.load(Ordering::SeqCst)
            );
            require!(
                script.foreign.load(Ordering::SeqCst) == 0,
                "a redial did not carry the attempt's ticket"
            );
            require!(upgrades == 1, "{upgrades} candidates upgraded");
            fixture.unfreeze().await
        },
    )
    .await
    .expect("a refused candidate is redialled until it opens");
}

/// While a redial is on the wire the session is not frozen: an OPEN is
/// admitted.  The owner's ROTATE_ABORT then ends the attempt, the dial task
/// is joined, and the held request's eventual answer starts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_is_admitted_mid_redial_and_an_abort_during_a_dial_joins_it() {
    run(&[REFUSE_503, Step::Hold], false, async |fixture| {
        let (script, _) = listener(fixture);
        fixture.control.control(prepare(10_000)).await?;
        script.held.notified().await;
        require!(dials(fixture) == 2, "the held request is the first redial");
        fixture.open(1).await?;
        let state = fixture.probe.wait(|_| true).await?;
        require!(!state.frozen, "admission froze while a redial was pending");

        fixture.control.control(abort()).await?;
        let aborted = aborted_reply(fixture).await?;
        require!(
            fixture.probe.evidence.borrow().dial_joins == [true],
            "the dial task was not joined exactly once: {:?}",
            fixture.probe.evidence.borrow().dial_joins
        );
        script.release.cancel();
        tokio::time::sleep(PAST_THE_NAMED_DELAY).await;
        let (_, upgrades) = listener(fixture);
        require!(
            dials(fixture) == 2 && upgrades == 0,
            "an aborted attempt dialled again or opened a socket"
        );

        fixture
            .control
            .control(ControlMessage::RotateAborted(RotateAborted {
                message_id: "c240-owner-aborted".to_owned(),
                reply_to: aborted.message_id,
                attempt: Fixture::attempt(),
                reason: "synthetic owner abort".to_owned(),
                closed_connection_id: "c240-candidate".to_owned(),
            }))
            .await?;
        fixture.probe.wait(|state| !state.frozen).await?;
        fixture.open(2).await
    })
    .await
    .expect("an abort during a redial dial");
}

/// The connector gives up first, through the real loop: the relay refuses
/// before the upgrade and names a delay longer than the attempt, so the dial
/// task reports the candidate failed after one request, which no relay
/// upgraded.  The owner has seen no candidate and aborts only at its
/// handshake deadline; an OPEN it forwards before then is admitted.
///
/// Without this the connector froze at the give-up and refused that OPEN
/// `GOAWAY` "connector is draining", which a consumer sees as a close after
/// its upgrade (the failure `verify-m7-trust-expiry` reported, there from
/// the connector's own handshake deadline).
///
/// The owner's ROTATE_ABORT then settles the attempt as before.  That the
/// give-up came first is evidenced by the abort finding no dial task to
/// join.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_after_the_redial_gave_up_is_admitted_until_the_owner_aborts() {
    const REFUSE_PAST_THE_ATTEMPT: Step = Step::Refuse {
        status: 503,
        retry_after_seconds: Some(30),
    };
    run(&[REFUSE_PAST_THE_ATTEMPT], false, async |fixture| {
        fixture.control.control(prepare(10_000)).await?;
        until("the refused dial", || dials(fixture) == 1).await?;
        // The dial task gives up at once (the named delay does not fit).
        // Wait until the session loop has handled its event: the candidate's
        // closure is then held for the owner's ROTATE_ABORT.  The OPEN below
        // is sent only after that, so it cannot be admitted mid-dial.
        fixture
            .probe
            .wait(|state| state.candidate_closure_held)
            .await?;

        let mut open = test_open(1);
        open.initial_send_window = WINDOW;
        open.initial_receive_window = WINDOW;
        open.metadata.insert(
            "permission_digest".to_owned(),
            "c240-synthetic-permission".to_owned(),
        );
        open.metadata
            .insert("grant_revision".to_owned(), "7".to_owned());
        let open_message_id = open.message_id.clone();
        fixture.control.control(ControlMessage::Open(open)).await?;
        let refusal = fixture
            .control
            .wait(|log| {
                log.iter().find_map(|wire| match wire {
                    Wire::Control(message) => match message.as_ref() {
                        ControlMessage::Opened(opened) if opened.stream_id == 1 => Some(None),
                        ControlMessage::Rejected(rejected)
                            if rejected.reply_to == open_message_id =>
                        {
                            Some(Some(rejected.code.clone()))
                        }
                        _ => None,
                    },
                    _ => None,
                })
            })
            .await?;
        require!(
            refusal.is_none(),
            "an OPEN after the redial gave up was refused {refusal:?}"
        );
        let state = fixture.probe.wait(|_| true).await?;
        require!(!state.frozen, "admission froze at the give-up");
        let (_, upgrades) = listener(fixture);
        require!(
            dials(fixture) == 1 && upgrades == 0,
            "the candidate dialled again or completed an upgrade"
        );

        fixture.control.control(abort()).await?;
        let aborted = aborted_reply(fixture).await?;
        require!(
            aborted.closed_connection_id == "c240-candidate",
            "the abort attested {:?}",
            aborted.closed_connection_id
        );
        require!(
            fixture.probe.evidence.borrow().dial_joins.is_empty(),
            "the abort found a dial task: the give-up had not happened first"
        );
        fixture.probe.wait(|state| state.frozen).await?;
        fixture
            .control
            .control(ControlMessage::RotateAborted(RotateAborted {
                message_id: "c240-owner-aborted".to_owned(),
                reply_to: aborted.message_id,
                attempt: Fixture::attempt(),
                reason: "synthetic owner abort".to_owned(),
                closed_connection_id: "c240-candidate".to_owned(),
            }))
            .await?;
        fixture.probe.wait(|state| !state.frozen).await?;
        fixture.open(2).await
    })
    .await
    .expect("an OPEN after the redial gave up");
}

/// A rotation candidate's dials end at this connector's candidate handshake
/// deadline, not at the PREPARE's `remaining_ms`, which is the overlap
/// budget.  Past the handshake deadline both endpoints hold the attempt in
/// `Aborting`, so nothing could use a socket opened then.
///
/// Measured in `verify-m7-trust-expiry`: with a 1 s handshake window and a
/// 2 s overlap, a redial was still pending 150 ms after the connector's own
/// handshake deadline.  Here the fixture's policy is the default (10 s
/// handshake, 30 s overlap) and the PREPARE leaves 25 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rotation_candidates_dial_budget_ends_at_the_handshake_deadline() {
    const REFUSE_PAST_THE_ATTEMPT: Step = Step::Refuse {
        status: 503,
        retry_after_seconds: Some(30),
    };
    run(&[REFUSE_PAST_THE_ATTEMPT], false, async |fixture| {
        fixture.control.control(prepare(25_000)).await?;
        until("the refused dial", || dials(fixture) == 1).await?;
        let budgets = fixture.probe.evidence.borrow().dial_budgets.clone();
        let handshake =
            Duration::from_millis(tunnel_protocol::rotation::DEFAULT_HANDSHAKE_TIMEOUT_MS);
        require!(
            budgets.len() == 1
                && budgets[0] <= handshake
                && budgets[0] > handshake - Duration::from_secs(1),
            "the dial budget is {budgets:?}, not the {handshake:?} handshake window"
        );
        fixture.control.control(abort()).await?;
        aborted_reply(fixture).await?;
        Ok(())
    })
    .await
    .expect("a rotation candidate's dial budget");
}

/// ROTATE_ABORT while the redial is waiting out a named delay: the wait is
/// abandoned and no dial follows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abort_during_the_redial_wait_makes_no_further_dial() {
    run(&[REFUSE_AND_WAIT], false, async |fixture| {
        fixture.control.control(prepare(10_000)).await?;
        until("the refused dial", || dials(fixture) == 1).await?;
        fixture.control.control(abort()).await?;
        aborted_reply(fixture).await?;
        require!(
            fixture.probe.evidence.borrow().dial_joins == [true],
            "the dial task was not joined"
        );
        tokio::time::sleep(PAST_THE_NAMED_DELAY).await;
        let (_, upgrades) = listener(fixture);
        require!(
            dials(fixture) == 1 && upgrades == 0,
            "an aborted attempt dialled again"
        );
        Ok(())
    })
    .await
    .expect("an abort during the redial wait");
}

/// The session stopping during the wait, and during a dial that the relay
/// never answers, ends promptly and dials nothing afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_stop_during_the_wait_or_a_dial_ends_the_redial() {
    for held in [false, true] {
        let steps: &[Step] = if held {
            &[REFUSE_503, Step::Hold]
        } else {
            &[REFUSE_AND_WAIT]
        };
        let expected = steps.len();
        run(steps, false, async |fixture| {
            let (script, _) = listener(fixture);
            fixture.control.control(prepare(10_000)).await?;
            if held {
                script.held.notified().await;
            } else {
                until("the refused dial", || dials(fixture) == 1).await?;
            }
            let stopping = Instant::now();
            fixture.cancellation.cancel();
            let mut actor = fixture.actor.take().ok_or("actor already joined")?;
            let joined = timeout(Duration::from_secs(2), &mut actor).await;
            if joined.is_err() {
                actor.abort();
                let _ = actor.await;
            }
            require!(
                joined.is_ok(),
                "the session did not stop while a redial was pending"
            );
            require!(
                stopping.elapsed() < Duration::from_secs(1),
                "the stop waited on the redial"
            );
            script.release.cancel();
            tokio::time::sleep(PAST_THE_NAMED_DELAY).await;
            let (_, upgrades) = listener(fixture);
            require!(
                dials(fixture) == expected && upgrades == 0,
                "a stopped session dialled again or opened a socket"
            );
            Ok(())
        })
        .await
        .expect("a session stop during a redial");
    }
}

/// A relay that upgrades and then closes is not redialled: the listener sees
/// exactly one request for the whole attempt.
///
/// Measured here, and not changed by E1-34: the connector does not read a
/// candidate before its DATA_READY, so it learns of this close only at the
/// candidate deadline, and freezes then.  This is the freeze the redial does
/// not remove (an ingress that upgrades and then cannot route ends this
/// way); the test pins both halves so a change to either is noticed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_after_the_upgrade_is_not_redialled() {
    run(&[Step::CloseAfterUpgrade], false, async |fixture| {
        const ATTEMPT: Duration = Duration::from_millis(1_500);
        let sent = Instant::now();
        fixture.control.control(prepare(1_500)).await?;
        fixture.probe.wait(|state| state.frozen).await?;
        let frozen_after = sent.elapsed();
        require!(
            frozen_after >= ATTEMPT - Duration::from_millis(100)
                && frozen_after < ATTEMPT + Duration::from_secs(1),
            "the close was noticed after {frozen_after:?}, not at the candidate deadline"
        );
        let (_, upgrades) = listener(fixture);
        require!(
            dials(fixture) == 1 && upgrades == 0,
            "a post-upgrade close was redialled: {} requests",
            dials(fixture)
        );
        Ok(())
    })
    .await
    .expect("a close after the upgrade");
}

/// A dial that fails below HTTP (the listener drops the connection before
/// TLS) is one prompt candidate failure and one connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transport_failure_is_not_redialled() {
    run(&[], true, async |fixture| {
        let sent = Instant::now();
        fixture.control.control(prepare(10_000)).await?;
        fixture.probe.wait(|state| state.frozen).await?;
        require!(
            sent.elapsed() < Duration::from_secs(2),
            "the candidate failure was not prompt"
        );
        tokio::time::sleep(PAST_THE_NAMED_DELAY).await;
        require!(
            dials(fixture) == 1,
            "a transport failure was redialled: {} connections",
            dials(fixture)
        );
        Ok(())
    })
    .await
    .expect("a transport failure");
}

/// A recovery episode on a bare actor whose candidate dial reaches the
/// scripted listener.
struct Recovering {
    actor: M2Actor,
    candidate: Candidate,
    events: mpsc::Receiver<ActorEvent>,
    /// Where the actor's control writes go; drained, never inspected.
    control: mpsc::Receiver<crate::QueuedMessage>,
    active_key: CarrierKey,
}

const EPISODE: &str = "e1-34-episode";

impl Recovering {
    async fn new(steps: &[Step], lost: usize) -> Proof<Self> {
        let (mut actor, active_key, active_receiver, control) =
            test_actor_with_carrier(M2_CARRIER_QUEUE_FRAMES);
        // Joinable carrier tasks, as the recovery close path requires.
        drop(active_receiver);
        let (active_tx, mut active_commands) = mpsc::channel(M2_CARRIER_QUEUE_FRAMES);
        let reader_cancel = actor.active.reader_cancel.clone();
        actor.active.tx = active_tx;
        actor.active.reader = Some(tokio::spawn(async move {
            reader_cancel.cancelled().await;
        }));
        actor.active.writer = Some(tokio::spawn(async move {
            while let Some(command) = active_commands.recv().await {
                if let CarrierCommand::Close(reply) = command {
                    let _ = reply.send(());
                    break;
                }
            }
        }));
        let (events_tx, events) = mpsc::channel(M2_EVENT_CAPACITY);
        actor.events = events_tx;
        let (listener, router, tls, transport, candidate) =
            Candidate::prepare(&mut actor.config, Arc::new(script(steps))).await?;
        actor.transport = Some(transport);
        let candidate = candidate.serve_after(lost, listener, router, tls);
        actor.remember_recovery_trigger(RecoveryTriggerClass::WriterFailed, &active_key);
        Ok(Self {
            actor,
            candidate,
            events,
            control,
            active_key,
        })
    }

    fn attempt(&self, attempt_no: u64) -> RotationAttemptIdentity {
        RotationAttemptIdentity::new(
            "session",
            1,
            "owner",
            format!("e1-34-rotation-{attempt_no}"),
            self.active_key.generation,
            self.active_key.generation + attempt_no,
            self.active_key.connection_id.clone(),
            format!("e1-34-candidate-{attempt_no}"),
        )
    }

    /// The owner's RECOVERY_BEGIN for `attempt_no`, then its closure record.
    async fn begin(&mut self, attempt_no: u64) -> Proof {
        while self.control.try_recv().is_ok() {}
        let remaining_ms = match self.actor.recovery.as_ref() {
            Some(recovery) => recovery
                .deadline_ms
                .saturating_sub(self.actor.now_ms())
                .max(1),
            None => self.actor.rotation.config().recovery_timeout_ms,
        };
        self.actor
            .handle_recovery_begin(RecoveryBegin {
                message_id: format!("e1-34-begin-{attempt_no}"),
                reply_to: String::new(),
                attempt: self.attempt(attempt_no),
                episode_id: EPISODE.to_owned(),
                attempt_no,
                roster: tunnel_protocol::rotation_control::StreamRoster::new(
                    "e1-34-roster",
                    vec![],
                ),
                remaining_ms,
            })
            .await
            .map_err(|e| format!("RECOVERY_BEGIN {attempt_no}: {}", e.safe_message()))?;
        let recovery = self.actor.recovery.as_ref().ok_or("no recovery context")?;
        let mut closed = RecoveryClosed {
            message_id: format!("e1-34-closed-{attempt_no}"),
            reply_to: recovery.begin.message_id.clone(),
            attempt: recovery.begin.attempt.clone(),
            episode_id: recovery.begin.episode_id.clone(),
            attempt_no: recovery.begin.attempt_no,
            closed_connection_ids: recovery.local_closed.closed_connection_ids.clone(),
            closure_digest: String::new(),
        };
        closed.closure_digest = closed
            .closure_digest_for(RecoverySide::Relay)
            .map_err(|e| e.to_string())?;
        self.actor
            .handle_recovery_closed(closed)
            .map_err(|e| format!("RECOVERY_CLOSED {attempt_no}: {}", e.safe_message()))
    }

    /// The owner's recovery ROTATE_PREPARE for `attempt_no`: starts the dial.
    async fn prepare(&mut self, attempt_no: u64, remaining_ms: u64) -> Proof {
        let recovery = self.actor.recovery.as_ref().ok_or("no recovery context")?;
        let reply_to = recovery.local_closed.message_id.clone();
        let closure_digest = recovery
            .progress
            .combined_digest()
            .ok_or("closure proofs are not combined")?
            .to_owned();
        self.actor
            .handle_rotate_prepare(RotatePrepare {
                message_id: format!("e1-34-prepare-{attempt_no}"),
                reply_to,
                attempt: self.attempt(attempt_no),
                attachment_purpose: DataAttachmentPurpose::Recovery {
                    episode_id: EPISODE.to_owned(),
                    attempt_no,
                    closure_digest,
                },
                attachment_ticket: "c240-synthetic-ticket".to_owned(),
                reconnect_credential: None,
                remaining_ms,
            })
            .await
            .map_err(|e| format!("ROTATE_PREPARE {attempt_no}: {}", e.safe_message()))
    }

    fn dials(&self) -> usize {
        self.candidate.script.dials.load(Ordering::SeqCst)
    }

    /// What the connector attests it closed for the current attempt.
    fn attested_closed(&self) -> Vec<String> {
        self.actor
            .recovery
            .as_ref()
            .map(|recovery| recovery.local_closed.closed_connection_ids.clone())
            .unwrap_or_default()
    }

    /// The superseded attempt left nothing behind: no pending candidate, no
    /// later request, no upgraded socket, and no event from its dial task.
    async fn nothing_follows(&mut self, dials: usize) -> Proof {
        require!(
            self.actor.pending_candidate.is_none(),
            "the superseded candidate is still pending"
        );
        self.candidate.script.release.cancel();
        tokio::time::sleep(PAST_THE_NAMED_DELAY).await;
        require!(
            self.dials() == dials,
            "a superseded attempt dialled again: {} requests, not {dials}",
            self.dials()
        );
        require!(
            self.candidate.upgrades.load(Ordering::SeqCst) == 0,
            "a superseded attempt opened a socket"
        );
        require!(
            self.events.try_recv().is_err(),
            "a joined dial task still delivered an event"
        );
        Ok(())
    }

    async fn finish(mut self) -> Proof {
        self.actor.cancellation.cancel();
        if let Some(pending) = self.actor.pending_candidate.take() {
            let (_, dial, _) = pending.into_resources();
            dial.abort();
            let _ = dial.await;
        }
        self.candidate.finish().await
    }
}

async fn recovering(steps: &[Step], scenario: impl AsyncFnOnce(&mut Recovering) -> Proof) -> Proof {
    recovering_after(0, steps, scenario).await
}

/// [`recovering`] with a listener that first drops `lost` connections.
async fn recovering_after(
    lost: usize,
    steps: &[Step],
    scenario: impl AsyncFnOnce(&mut Recovering) -> Proof,
) -> Proof {
    let mut recovering = Recovering::new(steps, lost).await?;
    let outcome = match timeout(WITHIN, scenario(&mut recovering)).await {
        Ok(outcome) => outcome,
        Err(_) => Err("scenario exceeded its bound".to_owned()),
    };
    combine(outcome, recovering.finish().await)
}

/// The owner gives up first, while the connector waits out a refusal: the
/// replacement RECOVERY_BEGIN joins the dial task, the connector attests the
/// abandoned candidate closed, and no dial follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_recovery_begin_during_the_redial_wait_ends_the_attempt() {
    recovering(&[REFUSE_AND_WAIT], async |recovery| {
        recovery.begin(1).await?;
        recovery.prepare(1, 20_000).await?;
        until("the refused dial", || recovery.dials() == 1).await?;
        recovery.begin(2).await?;
        require!(
            recovery.attested_closed() == ["e1-34-candidate-1"],
            "attempt two attests {:?}",
            recovery.attested_closed()
        );
        recovery.nothing_follows(1).await
    })
    .await
    .expect("a replacement during the redial wait");
}

/// The same while a redial is on the wire and unanswered: the dial is
/// joined, and the relay's late answer opens nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_recovery_begin_during_a_redial_dial_joins_it() {
    recovering(&[REFUSE_503, Step::Hold], async |recovery| {
        recovery.begin(1).await?;
        recovery.prepare(1, 20_000).await?;
        recovery.candidate.script.held.notified().await;
        require!(
            recovery.dials() == 2,
            "the held request is the first redial"
        );
        recovery.begin(2).await?;
        require!(
            recovery.attested_closed() == ["e1-34-candidate-1"],
            "attempt two attests {:?}",
            recovery.attested_closed()
        );
        recovery.nothing_follows(2).await
    })
    .await
    .expect("a replacement during a redial dial");
}

/// The connector gives up first: a relay that refuses for the whole attempt
/// yields one CandidateFailed inside the attempt's deadline and a bounded
/// number of requests; the episode is kept, and the owner's next attempt
/// attests the failed candidate closed exactly as when the owner gives up
/// first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_candidate_refused_for_its_whole_attempt_fails_once_and_is_replaced() {
    let always = [REFUSE_503; 64];
    recovering(&always, async |recovery| {
        const ATTEMPT_MS: u64 = 1_200;
        recovery.begin(1).await?;
        let prepared = Instant::now();
        recovery.prepare(1, ATTEMPT_MS).await?;
        let event = timeout(Duration::from_secs(5), recovery.events.recv())
            .await
            .map_err(|_| "the dial task reported nothing")?
            .ok_or("the event channel closed")?;
        require!(
            prepared.elapsed() < Duration::from_millis(ATTEMPT_MS),
            "the redial outlived its attempt: {:?}",
            prepared.elapsed()
        );
        let ActorEvent::Data(event) = event;
        require!(
            matches!(&event, CarrierEvent::CandidateFailed { attempt, .. } if **attempt == recovery.attempt(1)),
            "the dial task did not report its own candidate failed"
        );
        let dials = recovery.dials();
        require!(
            (2..=13).contains(&dials),
            "{dials} requests in one attempt"
        );
        recovery
            .actor
            .handle_carrier_event(event)
            .await
            .map_err(|e| format!("candidate failure: {}", e.safe_message()))?;
        require!(
            recovery.actor.recovery.is_some(),
            "a refused candidate ended the episode"
        );
        recovery.begin(2).await?;
        require!(
            recovery.attested_closed() == ["e1-34-candidate-1"],
            "attempt two attests {:?}",
            recovery.attested_closed()
        );
        recovery.nothing_follows(dials).await
    })
    .await
    .expect("a recovery candidate refused for its whole attempt");
}

/// Task row M7-C260.  The relay that carried the data was killed, and the load
/// balancer still leads the first two dials to it.  The third opens within the
/// same attempt and with the same ticket.  Before, the first one was the end
/// of the attempt, and the owner replaced it only after ten seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_candidate_passes_a_relay_that_is_gone() {
    recovering_after(2, &[], async |recovery| {
        recovery.begin(1).await?;
        let prepared = Instant::now();
        recovery.prepare(1, 20_000).await?;
        let event = timeout(Duration::from_secs(5), recovery.events.recv())
            .await
            .map_err(|_| "the dial task reported nothing")?
            .ok_or("the event channel closed")?;
        let ActorEvent::Data(event) = event;
        require!(
            matches!(&event, CarrierEvent::CandidateOpened { attempt, .. } if **attempt == recovery.attempt(1)),
            "the candidate did not open past a relay that is gone"
        );
        require!(
            recovery.dials() == 1,
            "{} requests with one ticket",
            recovery.dials()
        );
        require!(
            prepared.elapsed() < Duration::from_secs(4),
            "it took {:?}",
            prepared.elapsed()
        );
        Ok(())
    })
    .await
    .expect("a recovery candidate past a relay that is gone");
}

/// E1-33, measured on a hosted Linux run of the held-cut gate: the owner's
/// RECOVERY_BEGIN reached the connector before the connector had seen its
/// data carrier fail, so the episode had no recorded cause, and its end
/// read only "retained recovery failed: bounded rotation state failure".
/// The episode now names
/// the owner's announcement, and its end keeps the cause and the attempt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_episode_the_owner_began_first_names_that_when_it_ends() {
    recovering(&[REFUSE_AND_WAIT], async |recovery| {
        // The owner-first order: no carrier event was seen before the
        // announcement (the fixture otherwise records its carrier's loss).
        recovery.actor.first_recovery_trigger = None;
        recovery.begin(1).await?;
        let generation = recovery.attempt(1).old_generation;
        let ended = recovery
            .actor
            .control_lost_error("control socket closed".to_owned())
            .to_string();
        let expected = format!(
            "retained recovery failed: control socket closed during retained recovery; recovery_trigger=owner_recovery_begin; recovery_role=active; recovery_generation={generation}; recovery_attempt=1"
        );
        require!(ended == expected, "the episode ended as {ended:?}");
        // A later attempt of the same episode keeps the first cause.
        recovery.prepare(1, 20_000).await?;
        until("the refused dial", || recovery.dials() == 1).await?;
        recovery.begin(2).await?;
        let ended = recovery
            .actor
            .control_lost_error("control socket closed".to_owned())
            .to_string();
        require!(
            ended == expected.replace("recovery_attempt=1", "recovery_attempt=2"),
            "attempt two ended as {ended:?}"
        );
        recovery.nothing_follows(1).await
    })
    .await
    .expect("an episode the owner began first");
}
