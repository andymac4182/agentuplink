use super::*;

const MS: Duration = Duration::from_millis(1);

#[test]
fn path_counts_need_one_well_formed_report() {
    let path = PeerPath {
        round_trip: MS,
        sent: 500,
        lost: 2,
    };
    let mut headers = HeaderMap::new();
    assert_eq!(path_in(&headers), None);
    for invalid in ["", "1,2", "3,4,-1", "4,5,6,7", "1,18446744073709551616,1"] {
        headers.insert(PEER_PATH_HEADER, HeaderValue::from_static(invalid));
        assert_eq!(path_in(&headers), None);
    }
    headers.insert(PEER_PATH_HEADER, path_header(path));
    assert_eq!(path_in(&headers), Some(path));
    headers.append(PEER_PATH_HEADER, path_header(path));
    assert_eq!(path_in(&headers), None);
}

#[test]
fn combined_counts_do_not_wrap_on_large_reports() {
    let mut link = Link::new();
    link.second(MS, 0, 0);
    assert_eq!(link.second(MS, u64::MAX - 1, 0), Verdict::Stay);
    assert_eq!(link.second(MS, 1, 0), Verdict::Stay);
    assert_eq!(link.judge.clean.sent, u64::MAX);
    assert!(!link.judge.is_near());
}

use super::super::peer_runtime_probe_tests::H3Fixture;

/// Supply a clean minute up to the next real authenticated measurement.
fn qualifying_link(fixture: &H3Fixture) -> (super::Link, Option<PeerPath>) {
    let start = Instant::now() - CLEAN_FOR;
    let initial = PeerPath {
        round_trip: MS,
        sent: 0,
        lost: 0,
    };
    let mut link = super::Link {
        target: fixture.target.clone(),
        destination: fixture.destination(),
        judge: Judge::new(start),
        asked_at: 0,
        stands_over: PeerCarrier::Http3,
    };
    for second in 0..60 {
        link.judge
            .look(Some([initial; 2]), start + Duration::from_secs(second));
    }
    let here = Some(PeerPath {
        sent: PACKETS,
        ..initial
    });
    (link, here)
}

#[tokio::test]
async fn a_quiet_counter_reset_cannot_hide_behind_a_busy_replacement() {
    let fixture = H3Fixture::with_choice(None).await;
    let (mut link, here) = qualifying_link(&fixture);
    link.asked_at = PACKETS;
    link.judge.clean.sent = PACKETS;
    let here = here.expect("counters");
    link.assess(
        &fixture.client_runtime,
        Some(PeerPath { sent: 1, ..here }),
        Instant::now() + ANSWER,
    )
    .await;
    assert!(link.judge.totals.is_none());
    assert_eq!(link.judge.clean.sent, 0);
    assert_eq!(link.judge.round_trip(), None);
    assert_eq!(
        link.judge.look(Some([here; 2]), Instant::now()),
        Verdict::Stay
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_changed_membership_at_the_same_address_must_qualify_again() {
    let fixture = H3Fixture::with_choice(None).await;
    let peer = &fixture.client_runtime;
    peer.refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("primary");
    let (mut link, here) = qualifying_link(&fixture);
    link.assess(peer, here, Instant::now() + ANSWER).await;
    assert!(link.judge.is_near());
    let mut links = Links::new();
    let target = &fixture.target;
    links.judged.insert(target.node_id().to_owned(), link);
    let newer = PeerRouteTarget::for_test(
        target.node_id(),
        target.peer_endpoint(),
        target.server_name(),
        vec!["00".repeat(32)],
    );
    links.look(peer, vec![newer]).await;
    assert_eq!(peer.link_choices()[0].transport, PeerCarrier::Http3);
    assert!(
        peer.client
            .selected_call_connection(&fixture.destination())
            .is_none()
    );
    fixture.shutdown().await;
}

#[tokio::test]
async fn a_candidate_must_prove_both_the_target_and_its_health() {
    use axum::http::{Request, Response, StatusCode, Version};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tunnel_transport::{PeerServerStream, TlsIdentity};

    for wrong_identity in [true, false] {
        let probes = Arc::new(AtomicUsize::new(0));
        let count = probes.clone();
        let handler = move |_: TlsIdentity, request: Request<()>, stream: PeerServerStream| {
            let count = count.clone();
            async move {
                let (mut send, mut recv) = stream.split();
                assert!(recv.recv_chunk().await?.is_none());
                let mut response = Response::new(());
                if request.version() == Version::HTTP_2 {
                    count.fetch_add(1, Ordering::SeqCst);
                    if !wrong_identity {
                        *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
                    }
                } else if request.headers().contains_key(PEER_PATH_HEADER) {
                    response
                        .headers_mut()
                        .insert(PEER_PATH_HEADER, HeaderValue::from_static("1000,5000,0"));
                }
                send.send_response(response).await?;
                send.finish().await
            }
        };
        let fixture =
            H3Fixture::with_choice_identity(Some(Arc::new(handler)), wrong_identity).await;
        let peer = &fixture.client_runtime;
        let dest = fixture.destination();
        peer.refresh_required_routes(vec![fixture.target.clone()])
            .await
            .expect("healthy primary");
        if wrong_identity {
            // Prove TLS accepts the alternate as a fleet peer, so this
            // exercises the stricter per-destination check.
            let mut observed = None;
            let result = peer
                .client
                .go_nearby(&dest, |candidate| {
                    observed = Some(candidate.peer_identity().role_id().to_owned());
                    std::future::ready(false)
                })
                .await;
            assert!(result.is_err());
            assert_eq!(observed.as_deref(), Some("probe-other"));
        }
        let (mut link, here) = qualifying_link(&fixture);
        link.assess(peer, here, Instant::now() + ANSWER).await;
        assert_eq!(link.choice().why, Why::Refused);
        assert_eq!(probes.load(Ordering::SeqCst), usize::from(!wrong_identity));
        assert!(peer.client.selected_call_connection(&dest).is_none());
        assert_eq!(
            peer.client.connect_for_call(dest).await.unwrap().carrier(),
            PeerCarrier::Http3
        );
        assert!(peer.is_ready());
        fixture.shutdown().await;
    }
}

#[tokio::test]
async fn a_closed_secondary_starts_cooldown_even_with_a_healthy_primary() {
    let fixture = H3Fixture::with_choice(None).await;
    let peer = &fixture.client_runtime;
    let dest = fixture.destination();
    peer.refresh_required_routes(vec![fixture.target.clone()])
        .await
        .expect("healthy primary");
    let (mut link, here) = qualifying_link(&fixture);
    link.assess(peer, here, Instant::now() + ANSWER).await;
    let selected = peer
        .client
        .selected_call_connection(&dest)
        .expect("chosen secondary");
    selected.shutdown().await.expect("stop HTTP/2");
    drop(selected);
    let before = Instant::now();
    link.assess(peer, here, before + ANSWER).await;
    assert_eq!(link.choice().why, Why::Refused);
    assert!(link.judge.not_before >= before + FIRST_WAIT);
    for _ in 0..8 {
        let call = peer.client.connect_for_call(dest.clone()).await.unwrap();
        assert_eq!(call.carrier(), PeerCarrier::Http3);
    }
    assert!(peer.is_ready());
    fixture.shutdown().await;
}

/// A link can still carry calls while its original QUIC connection is silent.
/// Use real, authenticated HTTP/3 and HTTP/2 requests. Supply counts and an
/// elapsed clean interval so this also runs without Linux TCP statistics.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn choice_probes_follow_the_selected_calls_when_http3_stops_answering() {
    use axum::http::{Request, Response, Version};
    use std::sync::{
        Arc,
        atomic::{AtomicU8, AtomicUsize, Ordering},
    };
    use tunnel_transport::{PeerServerStream, TlsIdentity};

    let phase = Arc::new(AtomicU8::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    let mode = phase.clone();
    let answered = calls.clone();
    let handler = move |_: TlsIdentity, request: Request<()>, stream: PeerServerStream| {
        let phase = mode.load(Ordering::SeqCst);
        let calls = answered.clone();
        async move {
            assert_eq!(request.uri().path(), super::super::HEALTH_PATH);
            let measuring = request.headers().contains_key(PEER_PATH_HEADER);
            let (mut send, mut recv) = stream.split();
            assert!(recv.recv_chunk().await?.is_none());
            if (request.version() == Version::HTTP_3 && phase == 1)
                || (request.version() == Version::HTTP_2 && phase == 2)
            {
                tokio::time::sleep(2 * ANSWER).await;
                return Ok(());
            }
            if request.version() == Version::HTTP_2 {
                calls.fetch_add(1, Ordering::SeqCst);
            }
            let mut response = Response::new(());
            if measuring && phase < 3 {
                response
                    .headers_mut()
                    .insert(PEER_PATH_HEADER, HeaderValue::from_static("1000,5000,0"));
            }
            send.send_response(response).await?;
            send.finish().await
        }
    };
    let fixture = H3Fixture::with_choice(Some(Arc::new(handler))).await;
    let peer = &fixture.client_runtime;
    let destination = fixture.destination();
    let primary = peer
        .client
        .connect_for_request(destination.clone())
        .await
        .expect("primary");
    assert_eq!(primary.carrier(), PeerCarrier::Http3);
    let (mut link, here) = qualifying_link(&fixture);
    link.assess(peer, here, Instant::now() + ANSWER).await;
    assert_eq!(link.choice().why, Why::NearAndClean);

    assert_eq!(
        calls.swap(0, Ordering::SeqCst),
        1,
        "candidate must answer health first"
    );
    phase.store(1, Ordering::SeqCst);
    let deadline = Instant::now() + 150 * MS;
    assert!(
        peer.ask_health(&primary, &fixture.target, deadline, &mut false, true)
            .await
            .is_err()
    );
    for _ in 0..BLIND {
        link.assess(peer, here, Instant::now() + ANSWER).await;
        assert_eq!(link.choice().transport, PeerCarrier::Http2);
        assert_eq!(link.choice().why, Why::NearAndClean);
    }
    assert_eq!(calls.load(Ordering::SeqCst), BLIND as usize);
    assert_eq!(
        peer.client.stands_over(&destination).await,
        Some(PeerCarrier::Http3)
    );

    // The independent readiness pass must also reach the working path.
    let target = fixture.target.clone();
    peer.refresh_required_routes(vec![target.clone()])
        .await
        .expect("reachable over selected HTTP/2");
    assert!(peer.is_ready());
    assert_eq!(calls.load(Ordering::SeqCst), BLIND as usize + 1);

    // If the selected route itself stops reporting, return after two looks.
    phase.store(3, Ordering::SeqCst);
    link.assess(peer, here, Instant::now() + ANSWER).await;
    assert_eq!(link.choice().transport, PeerCarrier::Http2);
    link.assess(peer, here, Instant::now() + ANSWER).await;
    assert_eq!(link.choice().why, Why::NoAnswer);
    let next = peer
        .client
        .connect_for_call(destination)
        .await
        .expect("primary again");
    assert_eq!(next.carrier(), PeerCarrier::Http3);
    drop((next, primary));

    // If HTTP/2 is silent instead, readiness can still use HTTP/3 within
    // the original deadline. Stop using the failed selection immediately.
    phase.store(0, Ordering::SeqCst);
    let (mut again, here) = qualifying_link(&fixture);
    again.assess(peer, here, Instant::now() + ANSWER).await;
    assert_eq!(again.choice().transport, PeerCarrier::Http2);
    phase.store(2, Ordering::SeqCst);
    peer.probe_route_with_deadline(&target, Duration::from_secs(3))
        .await
        .expect("reachable over primary");
    assert!(
        peer.client
            .selected_call_connection(&fixture.destination())
            .is_none()
    );
    again.assess(peer, here, Instant::now() + ANSWER).await;
    assert_eq!(again.choice().why, Why::Refused);
    assert!(peer.is_ready());
    fixture.shutdown().await;
}

/// A link that is looked at every second.
struct Link {
    judge: Judge,
    now: Instant,
    totals: [PeerPath; 2],
}

impl Link {
    fn new() -> Self {
        let now = Instant::now();
        let nothing = PeerPath {
            round_trip: MS,
            sent: 0,
            lost: 0,
        };
        Self {
            judge: Judge::new(now),
            now,
            totals: [nothing; 2],
        }
    }

    /// One second in which each side sends `sent` packets and the other relay
    /// alone loses `lost` of its own.
    fn second(&mut self, round_trip: Duration, sent: u64, lost: u64) -> Verdict {
        self.now += LOOK_EVERY;
        for (side, lost) in [0, lost].into_iter().enumerate() {
            self.totals[side].round_trip = round_trip;
            self.totals[side].sent += sent;
            self.totals[side].lost += lost;
        }
        self.judge.look(Some(self.totals), self.now)
    }

    /// Seconds until the verdict changes something.
    fn until_change(&mut self, round_trip: Duration, sent: u64, lost: u64) -> (u64, Verdict) {
        for second in 1..100_000 {
            let verdict = self.second(round_trip, sent, lost);
            if verdict != Verdict::Stay {
                return (second, verdict);
            }
        }
        panic!("nothing changed: {}", self.judge.why());
    }

    fn near() -> Self {
        let mut link = Self::new();
        assert_eq!(link.until_change(MS, 10_000, 0).1, Verdict::GoNear);
        link
    }
}

#[test]
fn a_replacement_or_stale_observation_must_qualify_again() {
    for gap in [false, true] {
        let mut link = Link::new();
        for _ in 0..59 {
            assert_eq!(link.second(MS, 5_000, 0), Verdict::Stay);
        }
        assert!(link.judge.clean.sent >= PACKETS);
        if gap {
            link.now += LOOK_EVERY * 4;
        } else {
            link.totals[1].sent = 0;
        }
        assert_eq!(link.second(MS * 40, 1, 0), Verdict::Stay);
        assert_eq!(link.judge.why(), Why::Far);
        assert_eq!(link.judge.round_trip(), Some(40 * MS));
        assert_eq!(link.judge.clean.sent, 0);
        assert_eq!(link.until_change(MS, 10_000, 0), (60, Verdict::GoNear));
    }
}

#[tokio::test]
async fn a_saturated_measurement_pass_has_only_four_probes_in_flight() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let started = AtomicUsize::new(0);
    let releases = tokio::sync::Semaphore::new(0);
    let jobs = (0..31).map(|_| async {
        started.fetch_add(1, Ordering::SeqCst);
        releases.acquire().await.unwrap().forget();
    });
    let mut pass = std::pin::pin!(measure(jobs));
    assert!(futures_util::poll!(&mut pass).is_pending());
    assert_eq!(started.load(Ordering::SeqCst), MAX_CONCURRENT_PEER_PROBES);
    releases.add_permits(1);
    assert!(futures_util::poll!(&mut pass).is_pending());
    assert_eq!(
        started.load(Ordering::SeqCst),
        MAX_CONCURRENT_PEER_PROBES + 1
    );
    releases.add_permits(30);
    pass.await;
    assert_eq!(started.load(Ordering::SeqCst), 31);
}

#[test]
fn a_near_and_clean_link_moves_after_a_minute() {
    let mut link = Link::new();
    assert_eq!(link.until_change(MS, 10_000, 0), (60, Verdict::GoNear));
    assert!(link.judge.is_near());
    assert_eq!(link.judge.why(), Why::NearAndClean);
    for _ in 0..10_000 {
        assert_eq!(link.second(MS, 10_000, 0), Verdict::Stay);
    }
}

#[test]
fn a_quiet_link_stays_where_it_is() {
    let mut link = Link::new();
    // A few health answers and small calls.
    for _ in 0..1_000 {
        assert_eq!(link.second(MS, 20, 0), Verdict::Stay);
    }
    assert_eq!(link.judge.why(), Why::NotKnown);
}

#[test]
fn a_far_link_never_moves() {
    for round_trip in [3 * MS, 20 * MS, 80 * MS] {
        let mut link = Link::new();
        for _ in 0..1_000 {
            assert_eq!(link.second(round_trip, 10_000, 0), Verdict::Stay);
        }
        assert_eq!(link.judge.why(), Why::Far);
    }
}

#[test]
fn a_link_that_loses_packets_never_moves() {
    // One in 20,000, and one in 100.
    for lost in [1, 200] {
        let mut link = Link::new();
        for _ in 0..1_000 {
            assert_eq!(link.second(MS, 10_000, lost), Verdict::Stay);
        }
        assert!(!link.judge.is_near());
    }
}

#[test]
fn loss_that_only_the_other_relay_sees_ends_it_within_three_looks() {
    let mut link = Link::near();
    for _ in 0..1_000 {
        assert_eq!(link.second(MS, 10_000, 0), Verdict::Stay);
    }
    assert_eq!(link.until_change(MS, 10_000, 100), (3, Verdict::GoBack));
    assert_eq!(link.judge.why(), Why::LosesPackets);
}

#[test]
fn one_burst_of_loss_is_forgiven() {
    let mut link = Link::near();
    assert_eq!(link.second(MS, 10_000, 400), Verdict::Stay);
    for _ in 0..100 {
        assert_eq!(link.second(MS, 10_000, 0), Verdict::Stay);
    }
}

#[test]
fn a_few_lost_packets_on_a_busy_link_change_nothing() {
    // A full 10 Gbit/s link that loses some to its own bursts: many more than
    // three each second, and fewer than one in ten thousand.
    let mut link = Link::near();
    for _ in 0..1_000 {
        assert_eq!(link.second(MS, 400_000, 60), Verdict::Stay);
    }
}

#[test]
fn a_quiet_link_is_judged_after_as_many_packets_and_not_seconds() {
    // One in 2,500 at 200 packets a second, and at 20,000.
    for (sent, every, lost) in [(100, 25, 2), (10_000, 1, 8)] {
        let mut link = Link::near();
        let mut second = 0;
        let left = loop {
            second += 1;
            let lost = if second % every == 0 { lost } else { 0 };
            if link.second(MS, sent, lost) == Verdict::GoBack {
                break second;
            }
        };
        assert_eq!(left, 3 * every);
        assert_eq!(link.judge.why(), Why::LosesPackets);
    }
}

#[test]
fn a_full_queue_is_not_distance() {
    let mut link = Link::near();
    for second in 0..1_000 {
        let round_trip = if second % 5 == 0 { MS } else { 40 * MS };
        assert_eq!(link.second(round_trip, 10_000, 0), Verdict::Stay);
    }
    let (seconds, verdict) = link.until_change(40 * MS, 10_000, 0);
    assert_eq!((seconds <= 5, verdict), (true, Verdict::GoBack));
    assert_eq!(link.judge.why(), Why::Far);
}

#[test]
fn between_the_two_limits_a_link_stays_as_it_is() {
    let mut near = Link::near();
    let mut far = Link::new();
    for _ in 0..1_000 {
        assert_eq!(near.second(5 * MS, 10_000, 0), Verdict::Stay);
        assert_eq!(far.second(5 * MS, 10_000, 0), Verdict::Stay);
    }
    assert!(near.judge.is_near() && !far.judge.is_near());
}

#[test]
fn a_relay_that_does_not_say_what_it_sees_is_reached_as_before() {
    let mut link = Link::new();
    for _ in 0..1_000 {
        link.now += LOOK_EVERY;
        assert_eq!(link.judge.look(None, link.now), Verdict::Stay);
    }
    assert_eq!(link.judge.why(), Why::NoAnswer);

    // One that stops answering is left, but not for one lost answer.
    let mut link = Link::near();
    link.now += LOOK_EVERY;
    assert_eq!(link.judge.look(None, link.now), Verdict::Stay);
    assert_eq!(link.second(MS, 10_000, 0), Verdict::Stay);
    let mut verdicts = Vec::new();
    for _ in 0..BLIND {
        link.now += LOOK_EVERY;
        verdicts.push(link.judge.look(None, link.now));
    }
    assert_eq!(verdicts, [Verdict::Stay, Verdict::GoBack]);
}

#[test]
fn a_connection_that_closes_is_not_taken_for_loss_or_traffic() {
    let mut link = Link::near();
    for _ in 0..100 {
        link.second(MS, 10_000, 1);
    }
    // One of several closed, and its counts went with it.
    link.totals[1].sent = 5;
    link.totals[1].lost = 0;
    assert_eq!(link.second(MS, 10_000, 0), Verdict::Stay);
    assert_eq!(link.second(MS, 10_000, 0), Verdict::Stay);
}

#[test]
fn a_link_that_comes_and_goes_moves_less_and_less_often() {
    let mut link = Link::new();
    let start = link.now;
    let mut changes = 0;
    // It loses packets as soon as calls have moved.
    while link.now < start + Duration::from_secs(3_600) {
        let lost = if link.judge.is_near() { 200 } else { 0 };
        if link.second(MS, 10_000, lost) != Verdict::Stay {
            changes += 1;
        }
    }
    assert!((4..=12).contains(&changes), "{changes} changes in an hour");

    // After a long time that went well, it starts over.
    while !link.judge.is_near() {
        link.second(MS, 10_000, 0);
    }
    for _ in 0..LONGEST_WAIT.as_secs() {
        assert_eq!(link.second(MS, 10_000, 0), Verdict::Stay);
    }
    assert_eq!(link.until_change(MS, 10_000, 200), (3, Verdict::GoBack));
    let (seconds, verdict) = link.until_change(MS, 10_000, 0);
    assert_eq!((seconds <= 62, verdict), (true, Verdict::GoNear));
}

#[test]
fn a_link_without_http2_is_asked_less_and_less_often() {
    let mut link = Link::new();
    let mut waits = Vec::new();
    for _ in 0..7 {
        let (seconds, verdict) = link.until_change(MS, 10_000, 0);
        assert_eq!(verdict, Verdict::GoNear);
        link.judge.refused(link.now);
        assert_eq!(link.judge.why(), Why::Refused);
        waits.push(seconds);
    }
    assert_eq!(waits, [60, 60, 120, 240, 480, 960, 1_800]);
}
