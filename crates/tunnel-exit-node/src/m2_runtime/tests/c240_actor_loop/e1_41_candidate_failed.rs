//! E1-41/E1-51: the connector tells the owner that it has closed its
//! rotation candidate, through the real session loop and a real mTLS dial.
//!
//! The listener and the control peer are the C240 fixture's.  The owner is
//! the test: what these prove is when the connector sends
//! `ROTATE_CANDIDATE_FAILED`, with what, how often, and that it sends
//! nothing to an owner whose WELCOME did not list the feature.  What the
//! owner does with a report is proven in `tunnel-relay`
//! (`actor_candidate_failure_tests.rs`).
use super::e1_34_candidate_redial::{abort, aborted_reply, dials, listener, prepare, stop, until};
use super::*;

const WITHIN: Duration = Duration::from_secs(30);
/// Long enough for a report that should not exist to have been written.
const SETTLE: Duration = Duration::from_millis(400);

async fn run(
    steps: &[Step],
    dropping: bool,
    reports: bool,
    scenario: impl AsyncFnOnce(&mut Fixture) -> Proof,
) -> Proof {
    let script = Script {
        steps: steps.to_vec(),
        reports_candidate_failure: reports,
        ..Script::default()
    };
    let mut fixture = Fixture::build(Some(script), dropping).await?;
    let outcome = match timeout(WITHIN, scenario(&mut fixture)).await {
        Ok(outcome) => outcome,
        Err(_) => Err("scenario exceeded its bound".to_owned()),
    };
    combine(outcome, stop(&mut fixture).await)
}

/// Every report the control peer has received so far.
async fn reports(fixture: &Fixture) -> Proof<Vec<RotateCandidateFailed>> {
    fixture
        .control
        .wait(|log| {
            Some(
                log.iter()
                    .filter_map(|wire| match wire {
                        Wire::Control(message) => match message.as_ref() {
                            ControlMessage::RotateCandidateFailed(report) => Some(report.clone()),
                            _ => None,
                        },
                        _ => None,
                    })
                    .collect(),
            )
        })
        .await
}

async fn the_one_report(fixture: &Fixture, reason: &str) -> Proof {
    fixture
        .control
        .wait(|log| {
            log.iter().find_map(|wire| match wire {
                Wire::Control(message) => match message.as_ref() {
                    ControlMessage::RotateCandidateFailed(_) => Some(()),
                    _ => None,
                },
                _ => None,
            })
        })
        .await?;
    let seen = reports(fixture).await?;
    require!(seen.len() == 1, "{} reports, not one", seen.len());
    require!(
        seen[0].attempt == Fixture::attempt(),
        "the report names another attempt"
    );
    require!(
        seen[0].reason == reason,
        "the report says {:?}, not {reason:?}",
        seen[0].reason
    );
    Ok(())
}

/// Finish the abort the owner decides on a report, and show the session
/// serves again.
async fn owner_aborts(fixture: &mut Fixture) -> Proof {
    fixture.control.control(abort()).await?;
    let aborted = aborted_reply(fixture).await?;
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
    fixture.open(2).await?;
    let seen = reports(fixture).await?;
    require!(
        seen.len() == 1,
        "{} reports for one attempt after its abort",
        seen.len()
    );
    Ok(())
}

/// A dial that fails below HTTP freezes admission, as it always did, and is
/// reported at once with a ten-second handshake window still open.  The
/// owner's abort then settles the attempt and exactly one report was sent.
///
/// Before the message the owner heard nothing until its handshake deadline,
/// and the connector refused every forwarded OPEN for that long.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_dial_is_reported_once_and_at_once() {
    run(&[], true, true, async |fixture| {
        let sent = Instant::now();
        fixture.control.control(prepare(10_000)).await?;
        the_one_report(fixture, "dial_failed").await?;
        require!(
            sent.elapsed() < Duration::from_secs(2),
            "the report took {:?}",
            sent.elapsed()
        );
        fixture.probe.wait(|state| state.frozen).await?;
        owner_aborts(fixture).await
    })
    .await
    .expect("a failed dial is reported");
}

/// A candidate refused before the upgrade on every dial is reported when
/// the redials give up, and admission stays open as E1-34 left it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_candidate_is_reported_when_the_redials_give_up() {
    const REFUSE_PAST_THE_ATTEMPT: Step = Step::Refuse {
        status: 503,
        retry_after_seconds: Some(30),
    };
    run(&[REFUSE_PAST_THE_ATTEMPT], false, true, async |fixture| {
        fixture.control.control(prepare(10_000)).await?;
        until("the refused dial", || dials(fixture) == 1).await?;
        the_one_report(fixture, "refused_before_upgrade").await?;
        let state = fixture
            .probe
            .wait(|state| state.candidate_closure_held)
            .await?;
        require!(!state.frozen, "admission froze at the give-up");
        fixture.open(1).await?;
        owner_aborts(fixture).await
    })
    .await
    .expect("a refused candidate is reported");
}

/// The freeze E1-34 left (task row E1-41): a relay that upgrades and then
/// closes the socket without a frame.  Nothing reads a candidate before its
/// DATA_READY, so the close was noticed only at the candidate deadline.  On
/// a session that can report it, the opened socket is polled, the loss is
/// noticed within the deadline poll and reported, with the ten-second
/// handshake window still open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_close_after_the_upgrade_is_noticed_and_reported_before_the_deadline() {
    run(&[Step::CloseAfterUpgrade], false, true, async |fixture| {
        let sent = Instant::now();
        fixture.control.control(prepare(10_000)).await?;
        the_one_report(fixture, "closed").await?;
        require!(
            sent.elapsed() < Duration::from_secs(3),
            "the close was reported after {:?}",
            sent.elapsed()
        );
        fixture.probe.wait(|state| state.frozen).await?;
        let (_, upgrades) = listener(fixture);
        require!(
            dials(fixture) == 1 && upgrades == 0,
            "a post-upgrade close was redialled: {} requests",
            dials(fixture)
        );
        owner_aborts(fixture).await
    })
    .await
    .expect("a close after the upgrade is reported");
}

/// The owner's readiness for the candidate this attempt already closed.
fn ready_for(connection_id: &str) -> ControlMessage {
    ControlMessage::DataReady(DataReady::new(
        "c240-ready",
        "c240-prepare",
        "session",
        1,
        2,
        connection_id,
    ))
}

/// A relay queues a candidate's DATA_READY on the control socket before it
/// attaches the candidate, so a candidate that attached and then closed has
/// a DATA_READY in flight on another socket.  A connector that polls the
/// candidate can see the close first; the readiness is then late, not
/// foreign, and must not end the session (review of #313).  The attempt
/// still ends by the owner's ROTATE_ABORT.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_ready_that_arrives_after_the_close_was_seen_is_late_not_foreign() {
    run(&[Step::CloseAfterUpgrade], false, true, async |fixture| {
        fixture.control.control(prepare(10_000)).await?;
        the_one_report(fixture, "closed").await?;
        fixture.probe.wait(|state| state.frozen).await?;
        require!(
            fixture.status.borrow().late_candidate_readiness_ignored == 0,
            "late readiness was counted before any arrived"
        );
        fixture.control.control(ready_for("c240-candidate")).await?;
        fixture.control.barrier(b"e1-41-after-late-ready").await?;
        require!(
            fixture
                .actor
                .as_ref()
                .is_some_and(|actor| !actor.is_finished()),
            "a late DATA_READY for the closed candidate ended the session"
        );
        // The ignored readiness is counted in the published status, once
        // (task row E1-63, item 5).
        let counted = timeout(
            Duration::from_secs(5),
            fixture
                .status
                .wait_for(|status| status.late_candidate_readiness_ignored >= 1),
        )
        .await
        .map_err(|_| "the ignored late DATA_READY was not counted in the status".to_owned())?
        .map_err(|_| "the status channel closed".to_owned())?
        .late_candidate_readiness_ignored;
        require!(
            counted == 1,
            "one late DATA_READY was counted {counted} times"
        );
        owner_aborts(fixture).await
    })
    .await
    .expect("a late DATA_READY for the closed candidate is ignored");
}

/// Only the closed candidate's own readiness is late.  One naming any other
/// connection while the closure is held is still a protocol violation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_data_ready_for_another_connection_is_still_refused_after_the_close() {
    let outcome = run(&[Step::CloseAfterUpgrade], false, true, async |fixture| {
        fixture.control.control(prepare(10_000)).await?;
        the_one_report(fixture, "closed").await?;
        fixture.probe.wait(|state| state.frozen).await?;
        fixture.control.control(ready_for("c240-other")).await?;
        let actor = fixture.actor.as_mut().ok_or("no actor")?;
        let ended = timeout(Duration::from_secs(5), async {
            while !actor.is_finished() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        require!(
            ended.is_ok(),
            "a foreign DATA_READY did not end the session"
        );
        Ok(())
    })
    .await;
    let error = outcome.expect_err("the session ends with a protocol error");
    assert!(error.contains("DATA_READY"), "{error}");
}

/// The other direction of an upgrade: an owner whose WELCOME does not list
/// the feature (every relay built before it) is sent nothing.  Such an owner
/// cannot decode the message and ends the control socket on it
/// (`tunnel-relay` `http.rs`, the control route's `parse_control`), so one
/// report would cost the session.  The loss is handled as before the
/// message existed: admission freezes and the owner's deadline decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_connector_does_not_report_to_an_owner_that_did_not_list_the_feature() {
    for (steps, dropping) in [
        (&[][..], true),
        (
            &[Step::Refuse {
                status: 503,
                retry_after_seconds: Some(30),
            }][..],
            false,
        ),
    ] {
        run(steps, dropping, false, async |fixture| {
            fixture.control.control(prepare(10_000)).await?;
            fixture
                .probe
                .wait(|state| state.candidate_closure_held)
                .await?;
            tokio::time::sleep(SETTLE).await;
            let seen = reports(fixture).await?;
            require!(
                seen.is_empty(),
                "{} reports to an owner that did not list the feature",
                seen.len()
            );
            fixture.control.control(abort()).await?;
            aborted_reply(fixture).await.map(|_| ())
        })
        .await
        .expect("nothing is reported without the feature");
    }
}
