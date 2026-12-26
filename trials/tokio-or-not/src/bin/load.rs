//! load CALLERS_PORT EXITS_PORT RELAY_PID CERTIFICATES SECONDS EXITS WHERE SCENARIO...
//! The callers and the exits for one relay, on two threads with one epoll each,
//! and what the relay spent on them. A line of JSON for each scenario.
//!   small:closed:64      64 callers, each with its next call as soon as it has an answer
//!   small:rate:3000:64   3,000 calls a second at random moments, on at most 64 connections
//!   mib:... stream:...   1 MiB down; 100 pieces of 200 bytes, one a millisecond
//!   idle:18000           that many more connections, which say nothing from then on
//! WHERE: `any` exit, or an exit on the `same` or the `other` core for relays with one runtime a core.
#[allow(dead_code)]
#[path = "../wire.rs"]
mod wire;

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, VecDeque},
    fs,
    io::{self, Read, Write},
    net::TcpStream,
    os::fd::AsRawFd,
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, Ordering::Relaxed},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use bytes::{Buf, BytesMut};
use hdrhistogram::Histogram;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};

use wire::Tls;

const PIECES: u32 = 100;
const PIECE_SIZE: usize = 200;
const MIB: u64 = 1024 * 1024;

#[derive(Clone, Copy, PartialEq)]
enum Pace {
    Closed,
    Rate(f64),
}

#[derive(Clone, Copy)]
struct Scenario {
    kind: u8,
    pace: Pace,
    callers: usize,
    warm: Instant,
    end: Instant,
}

enum Role {
    Idle,
    Caller {
        index: usize,
        turn: usize,
        since: Option<Instant>,
        left: Option<u64>,
    },
    Exit {
        joined: bool,
        window: HashMap<u32, (u64, u64)>,
        frames: Vec<u8>,
    },
}

struct Conn {
    socket: TcpStream,
    tls: Tls,
    plain: BytesMut,
    out: Vec<u8>,
    sent: usize,
    role: Role,
}

struct Piece {
    at: Instant,
    conn: usize,
    call: u32,
    left: u32,
}
impl PartialEq for Piece {
    fn eq(&self, other: &Self) -> bool {
        self.at == other.at
    }
}
impl Eq for Piece {}
impl PartialOrd for Piece {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for Piece {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.at.cmp(&other.at)
    }
}

struct Side {
    poll: i32,
    conns: Vec<Conn>,
    pieces: BinaryHeap<Reverse<Piece>>,
    whole: Histogram<u64>,
    piece: Histogram<u64>,
    done: u64,
    epoch: Instant,
    exits: usize,
    place: Place,
    now: Scenario,
    buffer: Vec<u8>,
    random: u64,
    waiting: VecDeque<Instant>,
    quiet: Vec<usize>,
    blob: Vec<u8>,
    /// How many times a side had nothing left to wait for.
    over: Arc<AtomicU64>,
    rounds: u64,
}

#[derive(Clone, Copy)]
enum Place {
    Any,
    Same,
    Other,
}

fn histogram() -> Histogram<u64> {
    Histogram::new_with_bounds(1, 60_000_000_000, 3).expect("bounds")
}

impl Side {
    fn add(&mut self, conn: Conn) {
        conn.socket.set_nonblocking(true).expect("a socket");
        let mut event = libc::epoll_event {
            events: libc::EPOLLIN as u32,
            u64: self.conns.len() as u64,
        };
        // SAFETY: open descriptors, and an event that outlives the call.
        unsafe {
            libc::epoll_ctl(
                self.poll,
                libc::EPOLL_CTL_ADD,
                conn.socket.as_raw_fd(),
                &raw mut event,
            )
        };
        if let Role::Caller { .. } = conn.role {
            self.quiet.push(self.conns.len())
        }
        self.conns.push(conn);
    }

    fn call(&mut self, place: usize, since: Instant) {
        let exits = self.exits;
        let where_ = self.place;
        let kind = self.now.kind;
        let conn = &mut self.conns[place];
        let Role::Caller {
            index,
            turn,
            since: started,
            ..
        } = &mut conn.role
        else {
            return;
        };
        *turn += 1;
        let exit = match where_ {
            Place::Any => (*turn + *index) % exits,
            Place::Same => (*turn * 2 + *index % 2) % exits,
            Place::Other => (*turn * 2 + 1 + *index % 2) % exits,
        };
        *started = Some(since);
        let head = format!(
            "POST /call/{exit}/{kind} HTTP/1.1\r\nhost: relay.example\r\nauthorization: Bearer {:0>120}\r\naccept: */*\r\ncontent-type: application/json\r\ncontent-length: 100\r\n\r\n{:0>100}",
            index, turn
        );
        conn.tls.say(head.as_bytes());
        self.write(place);
    }

    fn write(&mut self, place: usize) {
        let conn = &mut self.conns[place];
        if let Role::Exit { frames, .. } = &mut conn.role
            && !frames.is_empty()
        {
            conn.tls.say(frames);
            frames.clear();
        }
        loop {
            if conn.sent == conn.out.len() {
                conn.out.clear();
                conn.sent = 0;
                conn.tls.drain(&mut conn.out);
                if conn.out.is_empty() {
                    return;
                }
            }
            match conn.socket.write(&conn.out[conn.sent..]) {
                Ok(n) => conn.sent += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    let mut event = libc::epoll_event {
                        events: (libc::EPOLLIN | libc::EPOLLOUT) as u32,
                        u64: place as u64,
                    };
                    // SAFETY: as above.
                    unsafe {
                        libc::epoll_ctl(
                            self.poll,
                            libc::EPOLL_CTL_MOD,
                            conn.socket.as_raw_fd(),
                            &raw mut event,
                        )
                    };
                    return;
                }
                Err(error) => panic!("the relay closed a connection: {error}"),
            }
        }
    }

    fn read(&mut self, place: usize) {
        let mut buffer = std::mem::take(&mut self.buffer);
        loop {
            let conn = &mut self.conns[place];
            match conn.socket.read(&mut buffer) {
                Ok(0) => panic!("the relay closed a connection"),
                Ok(n) => {
                    conn.tls.feed(&buffer[..n], &mut conn.plain).expect("TLS");
                    match conn.role {
                        Role::Exit { .. } => self.exit(place),
                        Role::Caller { .. } => self.caller(place),
                        Role::Idle => conn.plain.clear(),
                    }
                    if n < buffer.len() {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => panic!("{error}"),
            }
        }
        self.buffer = buffer;
        self.write(place);
    }

    fn caller(&mut self, place: usize) {
        let conn = &mut self.conns[place];
        let Role::Caller { since, left, .. } = &mut conn.role else {
            return;
        };
        if left.is_none() {
            let mut headers = [httparse::EMPTY_HEADER; 16];
            let mut head = httparse::Response::new(&mut headers);
            let httparse::Status::Complete(size) = head.parse(&conn.plain).expect("an answer")
            else {
                return;
            };
            assert_eq!(head.code, Some(200));
            let length = head
                .headers
                .iter()
                .find(|it| it.name == "content-length")
                .expect("a length")
                .value;
            *left = Some(
                std::str::from_utf8(length)
                    .expect("digits")
                    .parse()
                    .expect("digits"),
            );
            conn.plain.advance(size);
        }
        let due = left.as_mut().expect("just set");
        let now = Instant::now();
        let inside = now >= self.now.warm && now < self.now.end;
        if self.now.kind == 2 {
            while conn.plain.len() >= PIECE_SIZE {
                let sent = u64::from_be_bytes(conn.plain[..8].try_into().expect("eight"));
                conn.plain.advance(PIECE_SIZE);
                *due -= PIECE_SIZE as u64;
                if inside {
                    self.piece
                        .saturating_record((now - self.epoch).as_nanos() as u64 - sent)
                }
            }
        } else {
            *due -= conn.plain.len() as u64;
            conn.plain.clear();
        }
        if *due > 0 {
            return;
        }
        *left = None;
        let began = since.take().expect("a call");
        if inside {
            self.done += 1;
            self.whole
                .saturating_record((now - began).as_nanos() as u64);
        }
        if let Some(waited) = self.waiting.pop_front() {
            self.call(place, waited);
        } else if self.now.pace == Pace::Closed && now < self.now.end {
            self.call(place, now);
        } else {
            self.quiet.push(place);
        }
    }

    fn exit(&mut self, place: usize) {
        let epoch = self.epoch;
        let conn = &mut self.conns[place];
        let Role::Exit {
            joined,
            window,
            frames,
        } = &mut conn.role
        else {
            return;
        };
        if !*joined {
            assert!(conn.plain.starts_with(wire::JOINED));
            conn.plain.advance(wire::JOINED.len());
            *joined = true;
        }
        let mask = Some([0x37, 0xfa, 0x21, 0x3d]);
        while let Some(frame) = wire::next_frame(&mut conn.plain) {
            let call = frame.call;
            match frame.kind {
                wire::OPEN => match frame.body[0] {
                    0 => {
                        wire::frame(frames, mask, wire::HEAD, call, &[&1024_u64.to_be_bytes()]);
                        wire::frame(frames, mask, wire::DATA, call, &[&[1], &self.blob[..1024]]);
                    }
                    1 => {
                        wire::frame(frames, mask, wire::HEAD, call, &[&MIB.to_be_bytes()]);
                        window.insert(call, (MIB, wire::WINDOW));
                    }
                    _ => {
                        wire::frame(
                            frames,
                            mask,
                            wire::HEAD,
                            call,
                            &[&(u64::from(PIECES) * PIECE_SIZE as u64).to_be_bytes()],
                        );
                        self.pieces.push(Reverse(Piece {
                            at: Instant::now(),
                            conn: place,
                            call,
                            left: PIECES,
                        }));
                    }
                },
                wire::CREDIT => {
                    if let Some(it) = window.get_mut(&call) {
                        it.1 += u64::from_be_bytes(frame.body[..8].try_into().expect("eight"))
                    }
                }
                _ => {
                    window.remove(&call);
                }
            }
            if let Some((left, may)) = window.get_mut(&call) {
                while *left > 0 && *may > 0 {
                    let n = (*left).min(*may).min(wire::PIECE as u64);
                    *left -= n;
                    *may -= n;
                    wire::frame(
                        frames,
                        mask,
                        wire::DATA,
                        call,
                        &[&[u8::from(*left == 0)], &self.blob[..n as usize]],
                    );
                }
                if *left == 0 {
                    window.remove(&call);
                }
            }
        }
        let _ = epoch;
    }

    /// Sends the pieces whose time has come.
    fn due(&mut self) -> Option<Instant> {
        while let Some(Reverse(first)) = self.pieces.peek() {
            let now = Instant::now();
            if first.at > now {
                return Some(first.at);
            }
            let Reverse(it) = self.pieces.pop().expect("just seen");
            let mut piece = [0_u8; PIECE_SIZE];
            piece[..8].copy_from_slice(&((now - self.epoch).as_nanos() as u64).to_be_bytes());
            let Role::Exit { frames, .. } = &mut self.conns[it.conn].role else {
                continue;
            };
            wire::frame(
                frames,
                Some([1, 2, 3, 4]),
                wire::DATA,
                it.call,
                &[&[u8::from(it.left == 1)], &piece],
            );
            self.write(it.conn);
            if it.left > 1 {
                self.pieces.push(Reverse(Piece {
                    at: it.at + Duration::from_millis(1),
                    left: it.left - 1,
                    ..it
                }));
            }
        }
        None
    }

    fn gap(&mut self, rate: f64) -> Duration {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        let even = (self.random >> 11) as f64 / (1_u64 << 53) as f64;
        Duration::from_secs_f64(-(1.0 - even).ln() / rate)
    }

    fn turn(&mut self, until: Option<Instant>) {
        // SAFETY: a zeroed event is a valid one; the array is as long as we say.
        let mut events: [libc::epoll_event; 128] = unsafe { std::mem::zeroed() };
        let wait = until.map(|it| it.saturating_duration_since(Instant::now()));
        let time = wait.map(|it| libc::timespec {
            tv_sec: it.as_secs() as i64,
            tv_nsec: i64::from(it.subsec_nanos()),
        });
        let time = time.as_ref().map_or(std::ptr::null(), std::ptr::from_ref);
        let n = unsafe {
            libc::epoll_pwait2(self.poll, events.as_mut_ptr(), 128, time, std::ptr::null())
        };
        for event in &events[..n.max(0) as usize] {
            let (what, place) = (event.events, event.u64 as usize);
            if what & libc::EPOLLOUT as u32 != 0 {
                let mut again = libc::epoll_event {
                    events: libc::EPOLLIN as u32,
                    u64: place as u64,
                };
                // SAFETY: as above.
                unsafe {
                    libc::epoll_ctl(
                        self.poll,
                        libc::EPOLL_CTL_MOD,
                        self.conns[place].socket.as_raw_fd(),
                        &raw mut again,
                    )
                };
                self.write(place);
            }
            if what & !(libc::EPOLLOUT as u32) != 0 {
                self.read(place)
            }
        }
    }

    fn run(&mut self, scenario: Scenario, sides: usize) {
        self.now = scenario;
        self.whole.reset();
        self.piece.reset();
        self.done = 0;
        self.rounds += 1;
        let mut said = false;
        let mut mine: Vec<_> = Vec::new();
        self.quiet.retain(|place| {
            let Role::Caller { index, .. } = self.conns[*place].role else {
                return false;
            };
            let on = index < scenario.callers;
            if on {
                mine.push(*place)
            }
            !on
        });
        let resting = std::mem::replace(&mut self.quiet, mine);
        let mut next = Instant::now();
        if scenario.pace == Pace::Closed {
            for place in std::mem::take(&mut self.quiet) {
                self.call(place, next)
            }
        }
        let busy = |side: &Side| {
            side.conns
                .iter()
                .any(|it| matches!(it.role, Role::Caller { since: Some(_), .. }))
        };
        loop {
            let now = Instant::now();
            let mut until = self.due();
            if let Pace::Rate(rate) = scenario.pace
                && now < scenario.end
            {
                while next <= now {
                    match self.quiet.pop() {
                        Some(place) => self.call(place, next),
                        None => self.waiting.push_back(next),
                    }
                    next += self.gap(rate / sides as f64);
                }
                until = Some(until.map_or(next, |it| it.min(next)));
            }
            if now >= scenario.end {
                self.waiting.clear();
                if !said && !busy(self) {
                    said = true;
                    self.over.fetch_add(1, Relaxed);
                }
                // The other side's callers may still need the exits here.
                if said
                    && self.over.load(Relaxed) >= self.rounds * sides as u64
                    && self.pieces.is_empty()
                {
                    break;
                }
                if now > scenario.end + Duration::from_secs(20) {
                    panic!("calls that never end")
                }
            }
            let last = if now < scenario.end {
                scenario.end
            } else {
                now + Duration::from_millis(2)
            };
            self.turn(Some(until.map_or(last, |it| it.min(last))));
        }
        self.quiet.extend(resting);
    }
}

/// Bytes that the relay has as its own, and the kernel's, in KiB.
fn memory(pid: &str) -> (u64, u64) {
    let read = |path: &str, name: &str| {
        let text = fs::read_to_string(path).unwrap_or_default();
        text.lines()
            .find(|it| it.starts_with(name))
            .and_then(|it| it.split_whitespace().nth(1)?.parse().ok())
            .unwrap_or(0)
    };
    (
        read(&format!("/proc/{pid}/status"), "RssAnon:"),
        read("/proc/meminfo", "Slab:") + read("/proc/meminfo", "KernelStack:"),
    )
}

/// Processor time, time that it waited for a processor (both ns) and switches, of all threads.
fn spent(pid: &str) -> (u64, u64, u64) {
    let mut all = (0, 0, 0);
    for it in fs::read_dir(format!("/proc/{pid}/task"))
        .expect("the relay")
        .flatten()
    {
        let numbers: Vec<u64> = fs::read_to_string(it.path().join("schedstat"))
            .unwrap_or_default()
            .split_whitespace()
            .filter_map(|it| it.parse().ok())
            .collect();
        all.0 += numbers.first().unwrap_or(&0);
        all.1 += numbers.get(1).unwrap_or(&0);
        for line in fs::read_to_string(it.path().join("status"))
            .unwrap_or_default()
            .lines()
        {
            if line.contains("ctxt_switches") {
                all.2 += line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|it| it.parse::<u64>().ok())
                    .unwrap_or(0)
            }
        }
    }
    all
}

fn stolen() -> u64 {
    let text = fs::read_to_string("/proc/stat").expect("/proc/stat");
    text.lines()
        .next()
        .and_then(|it| it.split_whitespace().nth(8)?.parse().ok())
        .unwrap_or(0)
}

fn main() {
    let words: Vec<_> = std::env::args().skip(1).collect();
    let [
        callers_port,
        exits_port,
        pid,
        dir,
        seconds,
        exits,
        place,
        scenarios @ ..,
    ] = &words[..]
    else {
        panic!("see the first lines of load.rs")
    };
    let ports: [u16; 2] = [
        callers_port.parse().expect("a port"),
        exits_port.parse().expect("a port"),
    ];
    let seconds: f64 = seconds.parse().expect("seconds");
    let exits: usize = exits.parse().expect("how many exits");
    let place = match place.as_str() {
        "same" => Place::Same,
        "other" => Place::Other,
        _ => Place::Any,
    };
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut roots = RootCertStore::empty();
    for it in CertificateDer::pem_file_iter(format!("{dir}/ca.pem")).expect("ca.pem") {
        roots.add(it.expect("a certificate")).expect("a root")
    }
    #[allow(deprecated)]
    let mut config = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = rustls::client::Resumption::disabled();
    let config = Arc::new(config);
    let name = ServerName::try_from("relay.example").expect("a name");
    let open = |port: u16, role: Role| {
        let mut socket = TcpStream::connect(("127.0.0.1", port)).expect("the relay");
        socket.set_nodelay(true).expect("a socket");
        let mut client = rustls::ClientConnection::new(config.clone(), name.clone()).expect("TLS");
        client.set_buffer_limit(None);
        while client.is_handshaking() {
            client.complete_io(&mut socket).expect("a handshake");
        }
        Conn {
            socket,
            tls: Tls(client.into()),
            plain: BytesMut::new(),
            out: Vec::new(),
            sent: 0,
            role,
        }
    };
    let epoch = Instant::now();
    let over = Arc::new(AtomicU64::new(0));
    let never = Scenario {
        kind: 0,
        pace: Pace::Closed,
        callers: 0,
        warm: epoch,
        end: epoch,
    };
    let mut sides: Vec<_> = (0..2)
        .map(|index| Side {
            // SAFETY: a new descriptor.
            poll: unsafe { libc::epoll_create1(0) },
            conns: Vec::new(),
            pieces: BinaryHeap::new(),
            whole: histogram(),
            piece: histogram(),
            done: 0,
            epoch,
            exits,
            place,
            now: never,
            buffer: vec![0; wire::READ],
            random: 0x9E37_79B9 + index,
            waiting: VecDeque::new(),
            quiet: Vec::new(),
            blob: vec![7; wire::PIECE],
            over: over.clone(),
            rounds: 0,
        })
        .collect();
    for index in 0..exits {
        let mut conn = open(
            ports[1],
            Role::Exit {
                joined: false,
                window: HashMap::new(),
                frames: Vec::new(),
            },
        );
        conn.tls.say(
            format!(
                "GET /join/{index} HTTP/1.1\r\nhost: relay.example\r\nupgrade: websocket\r\n\r\n"
            )
            .as_bytes(),
        );
        sides[index / 2 % 2].add(conn);
        sides[index / 2 % 2].write_last();
    }
    let most = scenarios
        .iter()
        .filter(|it| !it.starts_with("idle"))
        .map(|it| {
            it.rsplit(':')
                .next()
                .and_then(|it| it.parse().ok())
                .expect("callers")
        })
        .max()
        .unwrap_or(1);
    for index in 0..most {
        sides[index / 2 % 2].add(open(
            ports[0],
            Role::Caller {
                index,
                turn: index,
                since: None,
                left: None,
            },
        ));
    }
    let barrier = Barrier::new(3);
    let done = [AtomicU64::new(0), AtomicU64::new(0)];
    thread::scope(|scope| {
        let mut tells = Vec::new();
        let (back, results) = mpsc::channel();
        for (index, mut side) in sides.into_iter().enumerate() {
            let (tell, inbox) = mpsc::channel::<Result<Scenario, Vec<Conn>>>();
            tells.push(tell);
            let (back, barrier, done) = (back.clone(), &barrier, &done);
            scope.spawn(move || {
                // SAFETY: a number for this thread only.
                unsafe { libc::prctl(libc::PR_SET_TIMERSLACK, 1) };
                for it in inbox {
                    match it {
                        Ok(scenario) => {
                            side.run(scenario, 2);
                            done[index].store(side.done, Relaxed);
                            // Both sides stay until both have what they wait for.
                            back.send((side.whole.clone(), side.piece.clone()))
                                .expect("the main thread");
                        }
                        Err(more) => {
                            for conn in more {
                                side.add(conn)
                            }
                        }
                    }
                    barrier.wait();
                }
            });
        }
        thread::sleep(Duration::from_millis(200));
        let mut before = memory(pid);
        for text in scenarios {
            let parts: Vec<_> = text.split(':').collect();
            if parts[0] == "idle" {
                let count: usize = parts[1].parse().expect("how many");
                before = memory(pid);
                let (began, used) = (Instant::now(), spent(pid).0);
                let mut more: [Vec<Conn>; 2] = thread::scope(|scope| {
                    let open = &open;
                    let port = ports[0];
                    [0, 1]
                        .map(|_| {
                            scope.spawn(move || {
                                (0..count / 2).map(|_| open(port, Role::Idle)).collect()
                            })
                        })
                        .map(|it| it.join().expect("opened"))
                });
                let took = began.elapsed().as_secs_f64();
                let used = spent(pid).0 - used;
                for (tell, more) in tells.iter().zip(&mut more) {
                    tell.send(Err(std::mem::take(more))).expect("a side")
                }
                barrier.wait();
                thread::sleep(Duration::from_secs(2));
                let after = memory(pid);
                let (quiet, _, _) = spent(pid);
                thread::sleep(Duration::from_secs(2));
                println!(
                    "{{\"load\":\"{text}\",\"joins_s\":{:.0},\"join_us\":{:.1},\"own_kib\":{:.2},\"kernel_kib\":{:.2},\"quiet_ms_s\":{:.2}}}",
                    count as f64 / took,
                    used as f64 / 1e3 / count as f64,
                    (after.0 as f64 - before.0 as f64) / count as f64,
                    (after.1 as f64 - before.1 as f64) / count as f64,
                    (spent(pid).0 - quiet) as f64 / 2e6
                );
                continue;
            }
            let kind = match parts[0] {
                "small" => 0,
                "mib" => 1,
                _ => 2,
            };
            let pace = if parts[1] == "closed" {
                Pace::Closed
            } else {
                Pace::Rate(parts[2].parse().expect("a rate"))
            };
            let now = Instant::now();
            let warm = now + Duration::from_millis(400);
            let scenario = Scenario {
                kind,
                pace,
                callers: parts[parts.len() - 1].parse().expect("callers"),
                warm,
                end: warm + Duration::from_secs_f64(seconds),
            };
            for tell in &tells {
                tell.send(Ok(scenario)).expect("a side")
            }
            thread::sleep(warm - Instant::now());
            let (first, own, lost) = (spent(pid), spent("self"), stolen());
            thread::sleep(scenario.end - Instant::now());
            let (last, own_last, lost_last) = (spent(pid), spent("self"), stolen());
            let (mut whole, mut piece) = results.recv().expect("a result");
            let more = results.recv().expect("a result");
            whole.add(more.0).expect("the same bounds");
            piece.add(more.1).expect("the same bounds");
            barrier.wait();
            let calls = done.iter().map(|it| it.load(Relaxed)).sum::<u64>().max(1) as f64;
            let at = |it: &Histogram<u64>, q| it.value_at_quantile(q) as f64 / 1e3;
            println!(
                "{{\"load\":\"{text}\",\"calls_s\":{:.0},\"us\":{:.2},\"cores\":{:.3},\"load_cores\":{:.3},\"wait_us\":{:.2},\"switches\":{:.3},\"p50\":{:.1},\"p99\":{:.1},\"p999\":{:.1},\"piece_p50\":{:.1},\"piece_p99\":{:.1},\"piece_p999\":{:.1},\"stolen_ms\":{},\"own_mib\":{:.1}}}",
                calls / seconds,
                (last.0 - first.0) as f64 / 1e3 / calls,
                (last.0 - first.0) as f64 / 1e9 / seconds,
                (own_last.0 - own.0) as f64 / 1e9 / seconds,
                (last.1 - first.1) as f64 / 1e3 / calls,
                (last.2 - first.2) as f64 / calls,
                at(&whole, 0.5),
                at(&whole, 0.99),
                at(&whole, 0.999),
                at(&piece, 0.5),
                at(&piece, 0.99),
                at(&piece, 0.999),
                (lost_last - lost) * 10,
                memory(pid).0 as f64 / 1024.0
            );
        }
        let _ = before;
        drop(tells);
        std::process::exit(0);
    });
}

impl Side {
    fn write_last(&mut self) {
        let last = self.conns.len() - 1;
        self.write(last);
    }
}
