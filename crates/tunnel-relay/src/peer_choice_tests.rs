use super::*;

const MS: Duration = Duration::from_millis(1);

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
