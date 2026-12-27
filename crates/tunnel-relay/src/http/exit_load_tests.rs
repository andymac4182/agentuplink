use super::*;
use tokio::time::advance;

const HERE: Uuid = Uuid::from_u128(1);
const ALSO_HERE: Uuid = Uuid::from_u128(2);
const THERE: Uuid = Uuid::from_u128(11);
const ELSEWHERE: Uuid = Uuid::from_u128(12);
const TENANT: Uuid = Uuid::from_u128(99);
const SERVICE: Uuid = Uuid::from_u128(98);
const MS: Duration = Duration::from_millis(1);

fn behind(exit: Uuid) -> Behind {
    Behind {
        exit: OwnerScope::new(TENANT, exit),
        service: SERVICE,
    }
}

struct Relay {
    loads: Loads,
    members: Vec<Member>,
}

impl Relay {
    /// Exits below ten are connected here.
    fn new(places: usize, exits: &[Uuid]) -> Self {
        let member = |&device: &Uuid| Member {
            device,
            here: device.as_u128() < 10,
            epoch: 1,
        };
        Self {
            loads: Loads::new(places),
            members: exits.iter().map(member).collect(),
        }
    }

    fn order(&mut self) -> Vec<(Uuid, Known)> {
        self.loads.order(TENANT, SERVICE, &self.members)
    }

    fn first(&mut self) -> Uuid {
        self.order()[0].0
    }

    /// Where more than half of the calls would go now.
    fn mostly(&mut self) -> Uuid {
        let away = (0..99).filter(|_| self.first() == THERE).count();
        if away > 49 { THERE } else { HERE }
    }

    /// Choose and start a call, as the admission task does.
    fn call(&mut self) -> (Uuid, Arc<CallWatch>) {
        let (exit, known) = self.order()[0];
        let call = self.to(exit);
        if known != Known::Good {
            finds_out(Some(&call));
        }
        (exit, call)
    }

    fn to(&mut self, exit: Uuid) -> Arc<CallWatch> {
        self.loads.begin_any(behind(exit))
    }

    fn many(&mut self, exit: Uuid, calls: usize) -> Vec<Arc<CallWatch>> {
        (0..calls).map(|_| self.to(exit)).collect()
    }

    /// One call that the exit answers after this long.
    async fn answered(&mut self, exit: Uuid, after: Duration, failed: bool) {
        let call = self.to(exit);
        advance(after).await;
        call.answered(failed);
    }

    /// The owner says how busy its exit is, this call included.
    fn told(&mut self, exit: Uuid, others: u32) {
        let call = self.to(exit);
        let mut told = call.tell();
        told.unanswered += others;
        told.open += others;
        // Its caller leaves at once, which says nothing of the exit's speed.
        call.hear(told);
    }
}

#[tokio::test(start_paused = true)]
async fn a_call_stays_here_until_the_exit_is_deep_in_work_and_the_other_is_not() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    relay.answered(HERE, 20 * MS, false).await;
    relay.answered(THERE, 5 * MS, false).await;
    let mut held = Vec::new();
    for unanswered in 0..3 {
        relay.told(THERE, 0);
        assert_eq!(relay.first(), HERE, "{unanswered} unanswered");
        held.push(relay.to(HERE));
    }
    assert_eq!(relay.first(), THERE);
    // Not when the other has nearly as much to do.
    relay.told(THERE, 2);
    assert_eq!(relay.first(), HERE);
    relay.told(THERE, 0);
    assert_eq!(relay.first(), THERE);
    drop(held);
    assert_eq!(relay.first(), HERE);
}

#[tokio::test(start_paused = true)]
async fn a_call_does_not_leave_for_an_exit_that_takes_longer_all_the_same() {
    // Eight fit side by side here, for 20 ms. Of sixteen, eight wait as long.
    for (there, held, expected) in [
        (45, 8, HERE),
        (45, 16, THERE),
        (90, 16, HERE),
        // Unless this one runs half of the calls that it may.
        (90, 32, THERE),
    ] {
        let mut relay = Relay::new(64, &[HERE, THERE]);
        let _ = relay.order();
        relay.answered(THERE, there * MS, false).await;
        relay.answered(HERE, 20 * MS, false).await;
        let eight = relay.many(HERE, 8);
        advance(20 * MS).await;
        eight.iter().for_each(|call| call.answered(false));
        relay.told(THERE, 0);
        let _held = relay.many(HERE, held);
        assert_eq!(relay.mostly(), expected, "{there} ms, {held} held");
    }
}

/// The service here takes as long as it always does, however many calls it
/// works on. There is no queue to leave.
#[tokio::test(start_paused = true)]
async fn many_calls_that_do_not_wait_for_each_other_are_no_overload() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    relay.answered(HERE, 20 * MS, false).await;
    relay.answered(THERE, 22 * MS, false).await;
    let mut running = std::collections::VecDeque::new();
    let mut left = Vec::new();
    for now in 0..3_000 {
        relay.told(THERE, 0);
        let (exit, call) = relay.call();
        if exit == THERE {
            left.push(now);
        }
        running.push_back((exit, call));
        if running.len() == 20 {
            running.pop_front().unwrap().1.answered(false);
        }
        advance(MS).await;
    }
    // Until enough of them have shown how many fit.
    let late = left.iter().filter(|&&now| now >= 1_000).count();
    assert!(late < 200, "{late} of {} after a second", left.len());
    // Now each takes twice as long, and more and more calls leave.
    let mut leave = 0;
    for _ in 0..400 {
        advance(2 * MS).await;
        running.pop_front().unwrap().1.answered(false);
        relay.told(THERE, 0);
        let (exit, call) = relay.call();
        leave += u32::from(exit == THERE);
        running.push_back((exit, call));
    }
    assert!(leave > 60, "{leave} left");
}

/// Four fit side by side here, for 50 ms each. The others wait for them.
#[tokio::test(start_paused = true)]
async fn a_burst_leaves_once_it_is_more_than_the_exit_has_shown_to_fit() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    relay.answered(THERE, 50 * MS, false).await;
    let bursts = async |relay: &mut Relay, side_by_side: usize| {
        for _ in 0..12 {
            let calls = relay.many(HERE, 8);
            for some in calls.chunks(side_by_side) {
                advance(50 * MS).await;
                some.iter().for_each(|call| call.answered(false));
            }
        }
    };
    let stay = |relay: &mut Relay| {
        relay.told(THERE, 0);
        let mut held = Vec::new();
        while relay.mostly() == HERE {
            held.push(relay.to(HERE));
        }
        held.len()
    };
    relay.answered(HERE, 50 * MS, false).await;
    bursts(&mut relay, 4).await;
    let of_four = stay(&mut relay);
    assert!((4..=5).contains(&of_four), "{of_four}");
    // It has more workers now, and later fewer.
    bursts(&mut relay, 8).await;
    let of_eight = stay(&mut relay);
    assert!((8..=12).contains(&of_eight), "{of_eight}");
    bursts(&mut relay, 3).await;
    let of_three = stay(&mut relay);
    assert!((3..=4).contains(&of_three), "{of_three}");
}

/// With few places the depth of three never comes, and long answered calls
/// leave none unanswered.
#[tokio::test(start_paused = true)]
async fn a_full_exit_never_keeps_a_call_here() {
    for places in 1..=8 {
        let mut relay = Relay::new(places, &[HERE, THERE]);
        let _ = relay.order();
        let sockets = relay.many(HERE, places);
        for socket in &sockets {
            socket.answered(false);
        }
        relay.told(THERE, 0);
        assert_eq!(relay.first(), THERE, "{places} places");
        // Both full: here, where the call may wait without a detour.
        relay.told(THERE, 8);
        assert_eq!(relay.first(), HERE, "{places} places");
    }
}

#[tokio::test(start_paused = true)]
async fn the_least_busy_exit_of_this_relay_comes_first_whatever_its_speed() {
    let mut relay = Relay::new(64, &[HERE, ALSO_HERE]);
    let _ = relay.order();
    let mut waiting = Vec::new();
    let (mut quick, mut slow) = (0, 0);
    // A call each millisecond. One exit answers after 2 ms, the other after 40.
    for now in 0..2_000_u32 {
        waiting.retain(|(until, call): &(u32, Arc<CallWatch>)| {
            let runs = *until > now;
            if !runs {
                call.answered(false);
            }
            runs
        });
        let (exit, call) = relay.call();
        let takes = if exit == HERE { 2 } else { 40 };
        *(if exit == HERE { &mut quick } else { &mut slow }) += 1;
        waiting.push((now + takes, call));
        advance(MS).await;
    }
    assert!(quick > 10 * slow && slow > 0, "{quick} quick, {slow} slow");
}

#[tokio::test(start_paused = true)]
async fn an_exit_that_fails_quickly_does_not_look_quiet() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    relay.told(THERE, 0);
    let (mut failed, mut good) = (0, 0);
    for _ in 0..10_000 {
        let (exit, call) = relay.call();
        if exit == HERE {
            failed += 1;
            call.answered(true);
        } else {
            good += 1;
            call.hear(call.tell());
            advance(MS).await;
            call.answered(false);
        }
        drop(call);
        advance(MS).await;
    }
    // Four at first, and about one a second for twenty seconds.
    assert!((10..40).contains(&failed), "{failed} failed, {good} good");
}

#[tokio::test(start_paused = true)]
async fn a_silent_exit_loses_its_place_and_gets_one_try_at_a_time_until_it_answers() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    relay.answered(HERE, 5 * MS, false).await;
    let mut unanswered = Vec::new();
    let mut last = 0;
    for step in 0..500 {
        let (exit, call) = relay.call();
        if exit == HERE {
            last = step;
            unanswered.push(call);
        } else {
            call.hear(call.tell());
            call.answered(false);
        }
        advance(10 * MS).await;
    }
    // Fewer than four at once are no reason to leave, so few enter the
    // silence. After its first second one call tries, and keeps the rest out.
    assert!(unanswered.len() <= 6, "{} calls", unanswered.len());
    assert!(last <= 130, "the last one at step {last}");
    // It answers again, and the calls that it never answered give up.
    unanswered.pop().expect("the try").answered(false);
    drop(unanswered);
    assert_eq!(relay.first(), HERE);
}

#[tokio::test(start_paused = true)]
async fn a_slow_service_is_not_silent() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    relay.answered(HERE, 900 * MS, false).await;
    let _call = relay.to(HERE);
    relay.told(THERE, 0);
    advance(3_000 * MS).await;
    assert_eq!(relay.first(), HERE);
    // Four times as long as usual is. One call then finds out.
    advance(700 * MS).await;
    let first = relay.order()[0];
    assert_eq!(first, (HERE, Known::Due));
    let _try = relay.call();
    assert_eq!(relay.first(), THERE);
}

#[tokio::test(start_paused = true)]
async fn an_exit_elsewhere_that_nothing_is_known_of_gets_one_call_at_a_time() {
    let mut relay = Relay::new(64, &[HERE, THERE, ELSEWHERE]);
    let _ = relay.order();
    let _held = relay.many(HERE, 20);
    let calls: Vec<_> = (0..10).map(|_| relay.call()).collect();
    let at = |exit| calls.iter().filter(|(it, _)| *it == exit).count();
    assert_eq!((at(THERE), at(ELSEWHERE), at(HERE)), (1, 1, 8));
    // An older owner answers and says nothing, so it stays at one at a time.
    for (exit, call) in &calls {
        if *exit != HERE {
            call.answered(false);
        }
    }
    let again: Vec<_> = (0..4).map(|_| relay.call().0).collect();
    assert!(again.contains(&THERE) || again.contains(&ELSEWHERE));
}

#[tokio::test(start_paused = true)]
async fn news_counts_for_a_second_and_only_the_newest_from_the_present_owner() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    let _held = relay.many(HERE, 9);
    let older = relay.to(THERE);
    advance(MS).await;
    relay.told(THERE, 0);
    assert_eq!(relay.first(), THERE);
    // The answer to a call that began before says that it was busy.
    let busy = Told {
        unanswered: 50,
        open: 50,
    };
    older.hear(busy);
    older.answered(false);
    assert_eq!(relay.first(), THERE);
    relay.told(THERE, 50);
    assert_eq!(relay.first(), HERE);

    // The exit connects again, and an answer of its old owner comes late.
    let old = relay.to(THERE);
    relay.members[1].epoch = 2;
    assert_eq!(relay.first(), HERE, "unknown, with a call under way");
    old.hear(busy);
    drop(old);
    assert_eq!(relay.first(), THERE, "unknown, so one call may find out");

    relay.told(THERE, 50);
    assert_eq!(relay.first(), HERE);
    advance(1_001 * MS).await;
    let there = relay.order().into_iter().find(|(exit, _)| *exit == THERE);
    assert_eq!(there, Some((THERE, Known::Unknown)), "old news is none");
}

/// The busiest of three never wins, and the others share what crosses, so a
/// quiet exit is not where every relay sends at once.
#[tokio::test(start_paused = true)]
async fn two_at_random_share_what_crosses() {
    const LAST: Uuid = Uuid::from_u128(13);
    let mut relay = Relay::new(64, &[HERE, THERE, ELSEWHERE, LAST]);
    let _ = relay.order();
    let _held = relay.many(HERE, 40);
    let mut won = HashMap::new();
    for _ in 0..3_000 {
        for (exit, others) in [(THERE, 0), (ELSEWHERE, 1), (LAST, 9)] {
            relay.told(exit, others);
        }
        *won.entry(relay.first()).or_insert(0) += 1;
    }
    let at = |exit| won.get(&exit).copied().unwrap_or(0);
    assert!((1_800..2_200).contains(&at(THERE)), "{won:?}");
    assert!((800..1_200).contains(&at(ELSEWHERE)), "{won:?}");
    assert_eq!(at(LAST), 0);
}

/// Eight relays find their own exit busy at the same moment. What they send
/// to the one quiet exit stays within what it can work on.
#[tokio::test(start_paused = true)]
async fn many_relays_do_not_all_rush_to_one_quiet_exit() {
    let mut relays: Vec<_> = (0..8)
        .map(|_| {
            let mut relay = Relay::new(64, &[HERE, THERE]);
            let _ = relay.order();
            relay
        })
        .collect();
    let mut held = Vec::new();
    // What the owner counts, and what each relay hears of it with its calls.
    let mut at_owner = Vec::new();
    for round in 0..8 {
        for relay in &mut relays {
            let (exit, call) = relay.call();
            if exit == THERE {
                at_owner.push(());
                let all = u32::try_from(at_owner.len()).unwrap();
                call.hear(Told {
                    unanswered: all,
                    open: all,
                });
            } else if round == 0 {
                held.extend(relay.many(HERE, 4));
            }
            held.push(call);
        }
        advance(MS).await;
    }
    assert!((1..=16).contains(&at_owner.len()), "{}", at_owner.len());
}

#[test]
fn what_an_owner_says_is_two_plain_numbers() {
    let told = Told {
        unanswered: 3,
        open: 17,
    };
    assert_eq!(told.to_string(), "3,17");
    assert_eq!(Told::read("3,17"), Some(told));
    for bad in [
        "",
        "3",
        ",",
        "3,",
        ",17",
        "3,17,1",
        "+3,17",
        "-3,17",
        " 3,17",
        "3, 17",
        "x,17",
        "4294967296,1",
    ] {
        assert_eq!(Told::read(bad), None, "{bad:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn exits_without_calls_are_forgotten() {
    let mut relay = Relay::new(64, &[]);
    let kept = relay.to(HERE);
    for exit in 100..1_000 {
        relay.to(Uuid::from_u128(exit));
        if exit == 500 {
            advance(FORGET + MS).await;
        }
    }
    assert!(relay.loads.exits.len() < 900);
    assert!(relay.loads.exits.contains_key(&behind(HERE)));
    drop(kept);
}

/// Codex's case: no exit here, two full ones elsewhere and one that is free.
#[tokio::test(start_paused = true)]
async fn a_full_exit_elsewhere_is_never_chosen_beside_a_free_one() {
    const LAST: Uuid = Uuid::from_u128(13);
    let mut relay = Relay::new(4, &[THERE, ELSEWHERE, LAST]);
    let _ = relay.order();
    for (exit, others) in [(THERE, 4), (ELSEWHERE, 4), (LAST, 0)] {
        relay.told(exit, others);
    }
    for _ in 0..200 {
        assert_eq!(relay.first(), LAST);
    }
}

/// Ten calls fail. A minute later one goes well, and another is under way.
#[tokio::test(start_paused = true)]
async fn failures_of_long_ago_do_not_come_back_with_the_next_call() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    for _ in 0..10 {
        relay.answered(HERE, MS, true).await;
    }
    relay.told(THERE, 0);
    let (_, _try) = relay.call();
    assert_eq!(relay.first(), THERE, "but for one call that tries it");
    drop(_try);
    advance(61 * 1_000 * MS).await;
    relay.answered(HERE, MS, false).await;
    let _under_way = relay.to(HERE);
    relay.told(THERE, 0);
    assert_eq!(relay.first(), HERE);
}

/// Four sessions outlast every patience and end as they should.
#[tokio::test(start_paused = true)]
async fn a_session_takes_a_place_and_is_no_sign_of_trouble() {
    let mut relay = Relay::new(8, &[HERE, THERE]);
    relay.answered(HERE, 5 * MS, false).await;
    let session = |relay: &Relay| {
        let place = relay.loads.begin_session(behind(HERE).exit);
        place.expect("a group uses it")
    };
    let four: Vec<_> = (0..4).map(|_| session(&relay)).collect();
    advance(9_000 * MS).await;
    relay.told(THERE, 0);
    assert_eq!(relay.first(), HERE);
    let more: Vec<_> = (0..4).map(|_| session(&relay)).collect();
    assert_eq!(relay.first(), THERE, "no place is left");
    drop((four, more));
    assert_eq!(relay.first(), HERE);
}

/// Each call to one service fails. The same exits' other service stays here.
#[tokio::test(start_paused = true)]
async fn a_service_that_fails_does_not_move_the_calls_to_another() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    let other = Behind {
        service: Uuid::from_u128(97),
        ..behind(HERE)
    };
    let members = relay.members.clone();
    let _ = relay.loads.order(TENANT, other.service, &members);
    for _ in 0..10 {
        relay.loads.begin_any(other).answered(true);
        advance(MS).await;
    }
    relay.told(THERE, 0);
    assert_eq!(relay.first(), HERE);
    assert_eq!(relay.order(), [(HERE, Known::Good), (THERE, Known::Good)]);
    let failing = relay.loads.order(TENANT, other.service, &members);
    assert_eq!(failing[0], (HERE, Known::Due), "one call finds out");
    finds_out(Some(&relay.loads.begin_any(other)));
    let failing = relay.loads.order(TENANT, other.service, &members);
    assert_eq!(failing[0].0, THERE);
    // Yet both take the exit's places.
    let _calls: Vec<_> = (0..64).map(|_| relay.loads.begin_any(other)).collect();
    assert_eq!(relay.first(), THERE);
}

/// 32 bits of the number are not enough: its lowest are then what decides.
#[test]
fn a_throw_reaches_every_number_below_its_bound() {
    let mut loads = Loads::new(1);
    for under in [1, 2, 3, 7, 31] {
        let thrown: std::collections::HashSet<_> = (0..2_000).map(|_| loads.throw(under)).collect();
        assert_eq!(thrown.len(), under);
        assert!(thrown.iter().all(|&it| it < under));
    }
}

#[tokio::test]
async fn only_calls_of_the_proxy_are_watched() {
    let admission = {
        let limits = crate::RelayLimits {
            exit_groups: crate::config::ExitGroups::LocalFirst,
            ..crate::RelayLimits::default()
        };
        let relay = Arc::new(tokio::sync::Semaphore::new(limits.max_pending_operations));
        super::super::ScopedAdmission::for_limits(&limits, relay)
    };
    let _known = admission.watch(behind(HERE)).await.expect("it counts");
    let session = admission
        .try_acquire(behind(HERE).exit, Uuid::nil())
        .await
        .unwrap();
    assert!(session.watch.is_none() && session._session.is_some());
    let call = admission.try_call(behind(HERE), Uuid::nil()).await.unwrap();
    assert!(call.watch.is_some() && call._session.is_none());
}

/// The service here works on one call at a time. Once that has shown, a call
/// does not wait behind a single one while another exit has none.
#[tokio::test(start_paused = true)]
async fn one_call_is_enough_to_leave_an_exit_where_the_next_is_known_to_wait() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    relay.answered(THERE, 21 * MS, false).await;
    relay.answered(HERE, 20 * MS, false).await;
    let first = relay.to(HERE);
    relay.told(THERE, 0);
    assert_eq!(relay.mostly(), HERE, "it is not known that the next waits");
    let second = relay.to(HERE);
    advance(20 * MS).await;
    first.answered(false);
    advance(20 * MS).await;
    second.answered(false);
    assert_eq!(relay.first(), HERE, "an exit without a call comes first");
    let _held = relay.to(HERE);
    assert_eq!(relay.mostly(), THERE);
    // Not for an exit that has one too, or takes longer than the wait.
    relay.told(THERE, 1);
    assert_eq!(relay.mostly(), HERE);
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    relay.answered(THERE, 45 * MS, false).await;
    relay.answered(HERE, 20 * MS, false).await;
    let two = relay.many(HERE, 2);
    advance(20 * MS).await;
    two[0].answered(false);
    advance(20 * MS).await;
    two[1].answered(false);
    relay.told(THERE, 0);
    let _held = relay.to(HERE);
    assert_eq!(relay.mostly(), HERE);
}

/// One long call beside another says little, and a few short ones correct it.
#[tokio::test(start_paused = true)]
async fn a_long_call_is_not_taken_for_a_queue_for_long() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let _ = relay.order();
    relay.answered(THERE, 20 * MS, false).await;
    relay.answered(HERE, 20 * MS, false).await;
    let two = relay.many(HERE, 2);
    advance(90 * MS).await;
    two.iter().for_each(|call| call.answered(false));
    for _ in 0..3 {
        let two = relay.many(HERE, 2);
        advance(20 * MS).await;
        two.iter().for_each(|call| call.answered(false));
    }
    relay.told(THERE, 0);
    let _held = relay.to(HERE);
    assert_eq!(relay.mostly(), HERE);
}

/// The service of an exit here, which works on so many calls at once.
struct Served {
    service: Uuid,
    width: usize,
    takes: Duration,
    waiting: std::collections::VecDeque<Arc<CallWatch>>,
    working: Vec<(Instant, Arc<CallWatch>)>,
}

impl Served {
    fn new(service: u128, width: usize, takes: Duration) -> Self {
        Self {
            service: Uuid::from_u128(service),
            width,
            takes,
            waiting: std::collections::VecDeque::new(),
            working: Vec::new(),
        }
    }

    /// One millisecond of work.
    fn work(&mut self) {
        let now = Instant::now();
        self.working.retain(|(ends, call)| {
            let goes_on = *ends > now;
            if !goes_on {
                call.answered(false);
            }
            goes_on
        });
        while self.working.len() < self.width {
            let Some(call) = self.waiting.pop_front() else {
                break;
            };
            self.working.push((now + self.takes, call));
        }
    }

    /// A call every `every` for so long, at the exit here or at the other,
    /// which has nothing else to do. Says how many left, of how many.
    async fn offered(&mut self, relay: &mut Relay, every: Duration, long: Duration) -> [u32; 2] {
        let behind = |exit| Behind {
            service: self.service,
            ..behind(exit)
        };
        let (here, there) = (behind(HERE), behind(THERE));
        let ends = Instant::now() + long;
        let mut next = Instant::now();
        let mut elsewhere: Vec<(Instant, Arc<CallWatch>)> = Vec::new();
        let [mut left, mut all] = [0, 0];
        while Instant::now() < ends {
            self.work();
            let now = Instant::now();
            elsewhere.retain(|(ends, call)| {
                if *ends <= now {
                    call.hear(call.tell());
                    call.answered(false);
                }
                *ends > now
            });
            if now >= next {
                next += every;
                let members = relay.members.clone();
                let order = relay.loads.order(TENANT, self.service, &members);
                all += 1;
                if order[0].0 == HERE {
                    self.waiting.push_back(relay.loads.begin_any(here));
                } else {
                    left += 1;
                    let call = relay.loads.begin_any(there);
                    elsewhere.push((now + self.takes, call));
                }
            }
            advance(MS).await;
        }
        [left, all]
    }
}

/// An exit's service is slow for a while: calls wait for each other, and some
/// leave. Then it works on as many as before, and they stay again.
#[tokio::test(start_paused = true)]
async fn what_was_learned_while_an_exit_was_slow_fades_when_it_recovers() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let mut served = Served::new(98, 8, 20 * MS);
    let every = 7 * MS;
    let [left, all] = served.offered(&mut relay, every, 3_000 * MS).await;
    assert!(left * 20 < all, "{left} of {all} left a healthy exit");
    served.width = 1;
    let [left, all] = served.offered(&mut relay, every, 3_000 * MS).await;
    assert!(left * 2 > all, "{left} of {all} left a slow one");
    served.width = 8;
    let [left, all] = served.offered(&mut relay, every, 4_000 * MS).await;
    assert!(left * 2 < all, "{left} of {all} left while it recovered");
    let [left, all] = served.offered(&mut relay, every, 3_000 * MS).await;
    assert!(
        left * 20 < all,
        "{left} of {all} left once it had recovered"
    );
}

/// Two services of one exit: one works on a call at a time, the other on many.
#[tokio::test(start_paused = true)]
async fn a_service_with_a_queue_moves_only_its_own_calls() {
    let mut relay = Relay::new(64, &[HERE, THERE]);
    let mut single = Served::new(97, 1, 20 * MS);
    let mut many = Served::new(98, 16, 20 * MS);
    let every = 7 * MS;
    let [mut alone, mut beside] = [[0, 0], [0, 0]];
    for round in 0..400 {
        // Ten milliseconds of each in turn, while the other's calls go on.
        let one = single.offered(&mut relay, every, 5 * MS).await;
        many.work();
        let other = many.offered(&mut relay, every, 5 * MS).await;
        single.work();
        if round > 100 {
            for (sum, more) in [(&mut alone, one), (&mut beside, other)] {
                sum[0] += more[0];
                sum[1] += more[1];
            }
        }
    }
    assert!(alone[0] * 3 > alone[1], "{alone:?} of the one with a queue");
    assert!(beside[0] * 20 < beside[1], "{beside:?} of the other");
}

/// Calls have waited at one exit here. The next one here, which has shown
/// nothing yet, is taken to be like it.
#[tokio::test(start_paused = true)]
async fn an_exit_here_learns_from_the_one_beside_it() {
    let mut relay = Relay::new(64, &[HERE, ALSO_HERE, THERE]);
    let _ = relay.order();
    for exit in [HERE, ALSO_HERE, THERE] {
        relay.answered(exit, 20 * MS, false).await;
    }
    let _both = [relay.to(HERE), relay.to(ALSO_HERE)];
    relay.told(THERE, 0);
    assert_ne!(relay.mostly(), THERE, "nobody has waited yet");
    let two = relay.many(HERE, 2);
    advance(40 * MS).await;
    two.iter().for_each(|call| call.answered(false));
    drop(two);
    relay.told(THERE, 0);
    assert_eq!(relay.mostly(), THERE);
}
