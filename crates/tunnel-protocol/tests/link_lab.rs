//! Deterministic application credit experiment. See docs/link-lab.md.
use std::cmp::Reverse;
use std::collections::BinaryHeap;
use tunnel_protocol::HttpWindow;
use tunnel_protocol::frame::Frame;
use tunnel_protocol::sequence::{Direction, StreamState};

const DIR: Direction = Direction::ConnectorToRelay;
const UNIT: usize = 1024;
const CAP: usize = HttpWindow::Standard.bytes() / UNIT;
const RECORDS: usize = 1024;

// Name, Mbit/s, RTT ms, one-way jitter bound ms, loss per thousand, mean burst.
#[derive(Clone, Copy)]
struct Link(&'static str, u64, u64, u64, u64, u64);
const LINKS: [Link; 4] = [
    Link("broadband", 100, 16, 0, 1, 1),
    Link("wifi", 25, 40, 12, 10, 6),
    Link("congested", 8, 90, 15, 20, 8),
    Link("weak", 3, 200, 30, 30, 10),
];

struct Wire {
    link: Link,
    seed: u64,
    bad: bool,
    free: u64,
    losses: usize,
}

impl Wire {
    fn draw(&mut self, n: u64) -> u64 {
        self.seed = self.seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        (self.seed >> 16) % n
    }

    fn transmit(&mut self, now: u64) -> (u64, bool) {
        let Link(_, rate, rtt, jitter, loss, burst) = self.link;
        self.free = self.free.max(now) + (UNIT as u64 * 8).div_ceil(rate);
        // Two-state Gilbert loss: P(B->G)=1/burst, stationary P(B)=loss/1000.
        self.bad = if self.bad {
            self.draw(burst) != 0
        } else {
            self.draw((1000 - loss) * burst) < loss
        };
        self.losses += usize::from(self.bad);
        let delay = rtt * 500 - jitter * 1000 + self.draw(2000 * jitter + 1);
        (self.free + delay, self.bad)
    }
}

struct Flow {
    tx: StreamState,
    rx: StreamState,
    start: Vec<u64>,
    arrived: Vec<bool>,
    delivered: usize,
    acked: usize,
    limit: usize,
    next_adjust: u64,
    min_rtt: u64,
    cuts: usize,
}

impl Flow {
    fn new(id: u64) -> Self {
        let stream = || StreamState::new(id, (CAP * UNIT) as u64).unwrap();
        Self {
            tx: stream(),
            rx: stream(),
            start: vec![0],
            arrived: vec![false; RECORDS + 1],
            delivered: 0,
            acked: 0,
            limit: CAP,
            next_adjust: 0,
            min_rtt: u64::MAX,
            cuts: 0,
        }
    }

    fn send(&mut self, now: u64) -> usize {
        let seq = self.start.len();
        let frame = Frame::data(
            1,
            1,
            self.tx.stream_id(),
            seq as u64,
            0,
            vec![seq as u8; UNIT],
        );
        self.tx.send_owned_frame(DIR, frame).unwrap();
        self.start.push(now);
        seq
    }

    fn deliver(&mut self, seq: usize) {
        assert!(!self.arrived[seq]);
        self.arrived[seq] = true;
        // The simulated reliable carrier holds later records behind a gap.
        while self.delivered < RECORDS && self.arrived[self.delivered + 1] {
            self.delivered += 1;
            let n = self.delivered as u64;
            let frame = self.tx.retained_replay(DIR, n, n).unwrap().pop().unwrap();
            self.rx.receive_owned_frame(DIR, frame).unwrap();
            let ready = self.rx.take_next_ready(DIR).unwrap();
            assert_eq!(ready.sequence, n);
            assert_eq!(ready.payload, [n as u8; UNIT]);
        }
    }

    fn update(&mut self) -> [Frame; 2] {
        let ack = Frame::ack(1, 1, self.rx.stream_id(), self.delivered as u64);
        let update = Frame::window_update(
            1,
            1,
            self.rx.stream_id(),
            ((self.delivered + CAP) * UNIT) as u64,
        );
        self.rx.send_frame(DIR.opposite(), &ack).unwrap();
        self.rx.send_frame(DIR.opposite(), &update).unwrap();
        [ack, update]
    }

    fn feedback(&mut self, [ack, update]: [Frame; 2], now: u64, adaptive: bool) {
        self.acked = ack.ack as usize;
        self.tx.receive_owned_frame(DIR.opposite(), ack).unwrap();
        self.tx.receive_owned_frame(DIR.opposite(), update).unwrap();
        assert_eq!(self.tx.direction(DIR).peer_acked(), self.acked as u64);
        let sample = now - self.start[self.acked];
        self.min_rtt = self.min_rtt.min(sample);
        if adaptive && now >= self.next_adjust {
            if sample > self.min_rtt * 5 / 4 {
                let reduced = (self.limit * 3 / 4).max(4);
                self.cuts += usize::from(reduced < self.limit);
                self.limit = reduced;
            } else {
                self.limit = (self.limit + 4).min(CAP);
            }
            self.next_adjust = now + self.min_rtt;
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct Report {
    elapsed: u64,
    latency: [u64; 3],
    peak_replay: usize,
    mean_replay: u64,
    losses: usize,
    cuts: usize,
    first_finish: u64,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Event {
    Retry(usize),
    Arrival(usize),
    Ack(usize),
}

fn simulate(link: Link, seed: u64, count: usize, adaptive: bool) -> Report {
    let mut wire = Wire {
        link,
        seed,
        bad: false,
        free: 0,
        losses: 0,
    };
    let mut flows: Vec<_> = (1..=count).map(|id| Flow::new(id as u64)).collect();
    let mut events = BinaryHeap::new();
    let mut updates = Vec::new();
    let mut latency = Vec::new();
    let mut now = 0;
    let mut first_finish = None;
    let mut peak_replay = 0;
    let mut replay_byte_us = 0;
    let mut turn = 0;
    let transmit = |wire: &mut Wire, now, id, seq| {
        let (at, lost) = wire.transmit(now);
        if lost {
            Reverse((at + link.2 * 500, id, Event::Retry(seq)))
        } else {
            Reverse((at, id, Event::Arrival(seq)))
        }
    };
    loop {
        // Round robin across eligible streams. A reduced local limit never
        // revokes credit already granted or discards outstanding records.
        let mut idle = 0;
        while idle < count {
            let id = turn;
            turn = (turn + 1) % count;
            let f = &mut flows[id];
            if f.start.len() <= RECORDS && f.start.len() <= f.acked + f.limit {
                let seq = f.send(now);
                events.push(transmit(&mut wire, now, id, seq));
                idle = 0;
            } else {
                idle += 1;
            }
        }
        let replay: usize = flows
            .iter()
            .map(|f| f.tx.direction(DIR).replay_bytes())
            .sum();
        peak_replay = peak_replay.max(replay);
        assert!(replay <= count * CAP * UNIT);
        let Some(Reverse((at, id, event))) = events.pop() else {
            break;
        };
        assert!(
            at >= now && at < 600_000_000,
            "virtual deadline, seed {seed}"
        );
        replay_byte_us += replay as u64 * (at - now);
        now = at;
        let f = &mut flows[id];
        match event {
            Event::Retry(seq) => events.push(transmit(&mut wire, now, id, seq)),
            Event::Arrival(seq) => {
                let before = f.delivered;
                f.deliver(seq);
                if f.delivered > before {
                    updates.push(Some(f.update()));
                    events.push(Reverse((
                        now + link.2 * 500,
                        id,
                        Event::Ack(updates.len() - 1),
                    )));
                }
            }
            Event::Ack(index) => {
                let before = f.acked;
                f.feedback(updates[index].take().unwrap(), now, adaptive);
                latency.extend(f.start[before + 1..=f.acked].iter().map(|t| now - t));
                if f.acked == RECORDS {
                    first_finish.get_or_insert(now);
                }
            }
        }
    }
    assert_eq!(latency.len(), count * RECORDS);
    for f in &flows {
        assert_eq!(f.delivered, RECORDS);
        assert_eq!(f.tx.direction(DIR).replay_len(), 0);
    }
    latency.sort_unstable();
    Report {
        elapsed: now,
        latency: [50, 95, 99].map(|p| latency[(latency.len() * p).div_ceil(100) - 1]),
        peak_replay,
        mean_replay: replay_byte_us / now,
        losses: wire.losses,
        cuts: flows.iter().map(|f| f.cuts).sum(),
        first_finish: first_finish.unwrap(),
    }
}

#[test]
fn clean_link_matches_serialization_plus_round_trip() {
    // At 8 Mbit/s one record takes 1024 us. The window covers the entire BDP.
    let report = simulate(Link("clean", 8, 10, 0, 0, 1), 1, 1, false);
    assert_eq!(report.elapsed, RECORDS as u64 * 1024 + 10_000);
    assert_eq!(report.losses, 0);
    assert_eq!(report.peak_replay, CAP * UNIT);
}

#[test]
fn burst_recovery_is_repeatable_and_bounded() {
    let link = LINKS[3];
    let fixed = simulate(link, 42, 4, false);
    assert_eq!(fixed, simulate(link, 42, 4, false));
    assert!(fixed.losses > 0);
    let adaptive = simulate(link, 42, 4, true);
    assert_eq!(fixed.losses, adaptive.losses);
    assert!(adaptive.cuts > 0);
    assert_eq!(fixed.cuts, 0);
}

#[test]
#[ignore = "paired virtual-time benchmark"]
fn degradation_matrix() {
    println!(
        "profile,seed,streams,adaptive,mbps,p50_us,p95_us,p99_us,peak_replay_bytes,mean_replay_bytes,retries,cuts,finish_spread_us"
    );
    for link in LINKS {
        for seed in [42, 4182, 20270102] {
            for count in [1, 4] {
                let mut control = None;
                for adaptive in [false, true] {
                    let r = simulate(link, seed, count, adaptive);
                    assert_eq!(*control.get_or_insert(r.losses), r.losses);
                    let mbps = (count * RECORDS * UNIT * 8) as f64 / r.elapsed as f64;
                    let [p50, p95, p99] = r.latency;
                    println!(
                        "{},{seed},{count},{adaptive},{mbps:.3},{p50},{p95},{p99},{},{},{},{},{}",
                        link.0,
                        r.peak_replay,
                        r.mean_replay,
                        r.losses,
                        r.cuts,
                        r.elapsed - r.first_finish
                    );
                }
            }
        }
    }
}
