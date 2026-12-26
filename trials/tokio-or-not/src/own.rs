//! A loop of our own: one thread for each core, epoll, no futures and no tasks.
//! A connection is a struct; what it says to another on the same core is a call
//! of a function, and to another core one message and at most one wake-up.
use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, VecDeque},
    io::{self, Read, Write},
    net::TcpStream,
    os::fd::AsRawFd,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering::SeqCst},
    },
    thread,
    time::Instant,
};

use bytes::{Bytes, BytesMut};
use rustls::ServerConfig;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};

use crate::{
    Door,
    wire::{self, Asked, Tls},
};

/// Where a connection lives: core, place and the place's generation.
#[derive(Clone, Copy, PartialEq)]
struct At(u32, u32, u32);

enum Note {
    New(Door, TcpStream),
    Open {
        to: At,
        call: u32,
        kind: u8,
        body: Bytes,
        from: At,
    },
    Credit {
        to: At,
        call: u32,
        bytes: u64,
    },
    Cancel {
        to: At,
        call: u32,
    },
    Head {
        to: At,
        call: u32,
        length: u64,
    },
    Data {
        to: At,
        call: u32,
        body: Bytes,
    },
    Lost {
        to: At,
        call: u32,
    },
}

struct Mailbox {
    tell: UnboundedSender<Note>,
    asleep: AtomicBool,
    bell: i32,
}

impl Mailbox {
    fn put(&self, note: Note) {
        let _ = self.tell.send(note);
        if self.asleep.swap(false, SeqCst) {
            let one = 1_u64;
            // SAFETY: eight bytes to an event descriptor that lives as long as the process.
            unsafe { libc::write(self.bell, (&raw const one).cast(), 8) };
        }
    }
}

struct World {
    tls: Arc<ServerConfig>,
    cores: Vec<Mailbox>,
    exits: Vec<OnceLock<At>>,
}

struct Call {
    id: u32,
    exit: At,
    left: Option<u64>,
    owed: u64,
}

enum Role {
    Caller(Option<Call>),
    Exit {
        joined: bool,
        calls: HashMap<u32, At>,
        frames: Vec<u8>,
    },
}

struct Conn {
    socket: TcpStream,
    tls: Tls,
    plain: BytesMut,
    out: Vec<u8>,
    sent: usize,
    blocked: bool,
    dirty: bool,
    until: Instant,
    role: Role,
}

struct Core {
    index: u32,
    world: Arc<World>,
    poll: i32,
    conns: Vec<(u32, Option<Box<Conn>>)>,
    free: Vec<u32>,
    here: VecDeque<Note>,
    dirty: Vec<u32>,
    timers: BinaryHeap<Reverse<(Instant, u32, u32)>>,
    next: u32,
    now: Instant,
    buffer: Vec<u8>,
}

impl Core {
    fn send(&mut self, to: At, note: Note) {
        if to.0 == self.index {
            self.here.push_back(note)
        } else {
            self.world.cores[to.0 as usize].put(note)
        }
    }

    fn at(&self, place: u32) -> At {
        At(self.index, place, self.conns[place as usize].0)
    }

    fn conn(&mut self, at: At) -> Option<&mut Conn> {
        let (generation, conn) = &mut self.conns[at.1 as usize];
        let conn = conn.as_deref_mut().filter(|_| *generation == at.2)?;
        if !conn.dirty {
            conn.dirty = true;
            self.dirty.push(at.1);
        }
        Some(conn)
    }

    fn note(&mut self, note: Note) {
        match note {
            Note::New(door, socket) => self.add(door, socket),
            Note::Open {
                to,
                call,
                kind,
                body,
                from,
            } => {
                let there = self.conn(to).is_some_and(|conn| match &mut conn.role {
                    Role::Exit { calls, frames, .. } => {
                        calls.insert(call, from);
                        wire::frame(frames, None, wire::OPEN, call, &[&[kind], &body]);
                        true
                    }
                    Role::Caller(_) => false,
                });
                if !there {
                    self.send(from, Note::Lost { to: from, call })
                }
            }
            Note::Credit { to, call, bytes } => {
                if let Some(Conn {
                    role: Role::Exit { frames, .. },
                    ..
                }) = self.conn(to)
                {
                    wire::frame(frames, None, wire::CREDIT, call, &[&bytes.to_be_bytes()]);
                }
            }
            Note::Cancel { to, call } => {
                if let Some(Conn {
                    role: Role::Exit { frames, calls, .. },
                    ..
                }) = self.conn(to)
                {
                    calls.remove(&call);
                    wire::frame(frames, None, wire::CANCEL, call, &[]);
                }
            }
            Note::Head { to, call, length } => {
                if let Some(Conn {
                    role: Role::Caller(Some(now)),
                    tls,
                    ..
                }) = self.conn(to)
                    && now.id == call
                {
                    now.left = Some(length);
                    tls.say(&wire::answer_head(length));
                }
            }
            Note::Data { to, call, body } => {
                let mut again = false;
                if let Some(Conn {
                    role: Role::Caller(asked),
                    tls,
                    plain,
                    ..
                }) = self.conn(to)
                    && let Some(now) = asked
                    && now.id == call
                {
                    tls.say(&body);
                    now.owed += body.len() as u64;
                    now.left = now.left.map(|it| it - body.len() as u64);
                    if now.left == Some(0) {
                        *asked = None;
                        again = !plain.is_empty();
                    }
                }
                if again {
                    self.ask(to.1)
                }
            }
            Note::Lost { to, call } => {
                if matches!(self.conn(to), Some(Conn { role: Role::Caller(Some(now)), .. }) if now.id == call)
                {
                    self.close(to.1);
                }
            }
        }
    }

    fn add(&mut self, door: Door, socket: TcpStream) {
        let place = self.free.pop().unwrap_or_else(|| {
            self.conns.push((0, None));
            self.conns.len() as u32 - 1
        });
        let role = match door {
            Door::Caller => Role::Caller(None),
            Door::Exit => Role::Exit {
                joined: false,
                calls: HashMap::new(),
                frames: Vec::new(),
            },
        };
        let mut event = libc::epoll_event {
            events: (libc::EPOLLIN | libc::EPOLLOUT | libc::EPOLLRDHUP | libc::EPOLLET) as u32,
            u64: u64::from(place),
        };
        // SAFETY: both descriptors are open and the event outlives the call.
        unsafe {
            libc::epoll_ctl(
                self.poll,
                libc::EPOLL_CTL_ADD,
                socket.as_raw_fd(),
                &raw mut event,
            )
        };
        let until = self.now + wire::PATIENCE;
        self.timers
            .push(Reverse((until, place, self.conns[place as usize].0)));
        let tls = Tls::server(&self.world.tls);
        self.conns[place as usize].1 = Some(Box::new(Conn {
            socket,
            tls,
            plain: BytesMut::new(),
            out: Vec::new(),
            sent: 0,
            blocked: false,
            dirty: false,
            until,
            role,
        }));
        self.read(place);
    }

    fn close(&mut self, place: u32) {
        let (generation, conn) = &mut self.conns[place as usize];
        let Some(conn) = conn.take() else { return };
        *generation += 1;
        self.free.push(place);
        match conn.role {
            Role::Caller(Some(call)) => self.send(
                call.exit,
                Note::Cancel {
                    to: call.exit,
                    call: call.id,
                },
            ),
            Role::Caller(None) => {}
            Role::Exit { calls, .. } => {
                for (call, to) in calls {
                    self.send(to, Note::Lost { to, call })
                }
            }
        }
    }

    fn read(&mut self, place: u32) {
        let mut buffer = std::mem::take(&mut self.buffer);
        loop {
            let Some(conn) = self.conns[place as usize].1.as_deref_mut() else {
                break;
            };
            let over = match conn.socket.read(&mut buffer) {
                Ok(0) => true,
                Ok(n) => {
                    let failed = conn.tls.feed(&buffer[..n], &mut conn.plain).is_err();
                    if !conn.dirty {
                        conn.dirty = true;
                        self.dirty.push(place);
                    }
                    let failed = failed
                        || match conn.role {
                            Role::Caller(None) => {
                                self.ask(place);
                                false
                            }
                            Role::Caller(_) => false,
                            Role::Exit { .. } => self.frames(place).is_err(),
                        };
                    if !failed && n < buffer.len() {
                        break;
                    }
                    failed
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => true,
            };
            if over {
                self.close(place);
                break;
            }
        }
        self.buffer = buffer;
    }

    /// A caller's next request, when it is whole.
    fn ask(&mut self, place: u32) {
        let me = self.at(place);
        let Some(conn) = self.conns[place as usize].1.as_deref_mut() else {
            return;
        };
        let asked = match wire::request(&mut conn.plain) {
            Ok(None) => return,
            Ok(Some(Asked::Call(it))) => it,
            _ => return self.close(place),
        };
        if conn.plain.is_empty() {
            conn.plain = BytesMut::new()
        }
        let Some(exit) = self
            .world
            .exits
            .get(asked.exit)
            .and_then(OnceLock::get)
            .copied()
        else {
            return self.close(place);
        };
        self.next += 1;
        let call = self.next << 4 | self.index;
        conn.role = Role::Caller(Some(Call {
            id: call,
            exit,
            left: None,
            owed: 0,
        }));
        conn.until = self.now + wire::PATIENCE;
        self.send(
            exit,
            Note::Open {
                to: exit,
                call,
                kind: asked.kind,
                body: asked.body,
                from: me,
            },
        );
    }

    fn frames(&mut self, place: u32) -> io::Result<()> {
        let me = self.at(place);
        let world = self.world.clone();
        loop {
            let Some(conn) = self.conns[place as usize].1.as_deref_mut() else {
                return Ok(());
            };
            let Role::Exit { joined, calls, .. } = &mut conn.role else {
                return Ok(());
            };
            if !*joined {
                let Some(Asked::Join(which)) = wire::request(&mut conn.plain)? else {
                    return Ok(());
                };
                *joined = true;
                conn.tls.say(wire::JOINED);
                let _ = world.exits[which].set(me);
            }
            let Some(frame) = wire::next_frame(&mut conn.plain) else {
                return Ok(());
            };
            let call = frame.call;
            let Some(&to) = calls.get(&call) else {
                continue;
            };
            let note = match frame.kind {
                wire::HEAD => Note::Head {
                    to,
                    call,
                    length: u64::from_be_bytes(frame.body[..8].try_into().expect("eight")),
                },
                _ => {
                    if frame.body[0] == 1 {
                        calls.remove(&call);
                    }
                    Note::Data {
                        to,
                        call,
                        body: frame.body.slice(1..),
                    }
                }
            };
            self.send(to, note);
        }
    }

    fn write(&mut self, place: u32) {
        let Some(conn) = self.conns[place as usize].1.as_deref_mut() else {
            return;
        };
        if let Role::Exit { frames, .. } = &mut conn.role
            && !frames.is_empty()
        {
            conn.tls.say(frames);
            frames.clear();
        }
        if conn.blocked {
            return;
        }
        loop {
            if conn.sent == conn.out.len() {
                conn.out.clear();
                conn.sent = 0;
                conn.tls.drain(&mut conn.out);
                if conn.out.is_empty() {
                    break;
                }
            }
            match conn.socket.write(&conn.out[conn.sent..]) {
                Ok(n) => conn.sent += n,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    conn.blocked = true;
                    return;
                }
                Err(_) => return self.close(place),
            }
        }
        if conn.out.capacity() > 4 * wire::PIECE {
            conn.out = Vec::new()
        }
        if let Role::Caller(Some(call)) = &mut conn.role
            && call.owed >= wire::WINDOW / 4
        {
            let note = Note::Credit {
                to: call.exit,
                call: call.id,
                bytes: std::mem::take(&mut call.owed),
            };
            self.send(note_to(&note), note);
        }
    }

    fn run(mut self, mut inbox: UnboundedReceiver<Note>) {
        // SAFETY: a zeroed event is a valid one.
        let mut events: [libc::epoll_event; 256] = unsafe { std::mem::zeroed() };
        let world = self.world.clone();
        let mine = &world.cores[self.index as usize];
        loop {
            loop {
                while let Some(note) = self.here.pop_front() {
                    self.note(note)
                }
                let mut some = false;
                while let Ok(note) = inbox.try_recv() {
                    some = true;
                    self.note(note);
                }
                if some || !self.here.is_empty() {
                    continue;
                }
                if self.dirty.is_empty() {
                    break;
                }
                let mut dirty = std::mem::take(&mut self.dirty);
                for place in dirty.drain(..) {
                    if let Some(conn) = self.conns[place as usize].1.as_deref_mut() {
                        conn.dirty = false
                    }
                    self.write(place);
                }
                if self.dirty.is_empty() {
                    self.dirty = dirty
                }
            }
            let mut wait = -1;
            while let Some(&Reverse((time, place, generation))) = self.timers.peek() {
                if time > self.now {
                    wait = (time - self.now).as_millis() as i32 + 1;
                    break;
                }
                self.timers.pop();
                let (now, conn) = &self.conns[place as usize];
                if let Some(conn) = conn
                    && *now == generation
                {
                    if conn.until > self.now {
                        self.timers.push(Reverse((conn.until, place, generation)))
                    } else {
                        self.close(place)
                    }
                }
            }
            mine.asleep.store(true, SeqCst);
            // A note that came before `asleep` was set rang no bell.
            if !inbox.is_empty() || !self.here.is_empty() {
                mine.asleep.store(false, SeqCst);
                wait = 0;
            }
            // SAFETY: the array is as long as we say.
            let n = unsafe {
                libc::epoll_wait(self.poll, events.as_mut_ptr(), events.len() as i32, wait)
            };
            mine.asleep.store(false, SeqCst);
            self.now = Instant::now();
            for event in &events[..n.max(0) as usize] {
                let (what, whose) = (event.events, event.u64);
                if whose == u64::MAX {
                    let mut it = 0_u64;
                    // SAFETY: eight bytes from our own event descriptor.
                    unsafe { libc::read(mine.bell, (&raw mut it).cast(), 8) };
                    continue;
                }
                let place = whose as u32;
                if what & libc::EPOLLOUT as u32 != 0
                    && let Some(conn) = self.conns[place as usize].1.as_deref_mut()
                    && conn.blocked
                {
                    conn.blocked = false;
                    if !conn.dirty {
                        conn.dirty = true;
                        self.dirty.push(place);
                    }
                }
                if what
                    & (libc::EPOLLIN | libc::EPOLLHUP | libc::EPOLLERR | libc::EPOLLRDHUP) as u32
                    != 0
                {
                    self.read(place)
                }
            }
        }
    }
}

fn note_to(note: &Note) -> At {
    match note {
        Note::Credit { to, .. } => *to,
        _ => unreachable!(),
    }
}

pub fn one_for_each_core(threads: usize, tls: Arc<ServerConfig>) -> crate::Start {
    let (cores, inboxes): (Vec<_>, Vec<_>) = (0..threads)
        .map(|_| {
            let (tell, inbox) = unbounded_channel();
            // SAFETY: a new descriptor.
            let bell = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            (
                Mailbox {
                    tell,
                    asleep: AtomicBool::new(false),
                    bell,
                },
                inbox,
            )
        })
        .unzip();
    let exits = (0..64).map(|_| OnceLock::new()).collect();
    let world = Arc::new(World { tls, cores, exits });
    for (index, inbox) in inboxes.into_iter().enumerate() {
        let world = world.clone();
        let run = move || {
            crate::pin_to(index);
            // SAFETY: a new descriptor, and an event that outlives the call.
            let poll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            let mut event = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: u64::MAX,
            };
            unsafe {
                libc::epoll_ctl(
                    poll,
                    libc::EPOLL_CTL_ADD,
                    world.cores[index].bell,
                    &raw mut event,
                )
            };
            let core = Core {
                index: index as u32,
                world,
                poll,
                conns: Vec::new(),
                free: Vec::new(),
                here: VecDeque::new(),
                dirty: Vec::new(),
                timers: BinaryHeap::new(),
                next: 0,
                now: Instant::now(),
                buffer: vec![0; wire::READ],
            };
            core.run(inbox);
        };
        thread::Builder::new()
            .name(format!("core-{index}"))
            .spawn(run)
            .expect("a thread");
    }
    Box::new(move |index, door, socket| world.cores[index % threads].put(Note::New(door, socket)))
}
