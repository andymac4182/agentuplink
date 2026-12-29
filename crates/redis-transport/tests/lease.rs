//! The contract of leased connections, against servers that the test plays.

use std::{
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Wake, Waker},
    time::Duration,
};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Kind, LeaseConfig, Leased, Leases, Login, Request,
    Sent, Stage, Value, Verify,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    task::coop,
    time::{Instant, sleep, timeout},
};

const SECOND: Duration = Duration::from_secs(1);

/// Answers each command with its own words, but for those with a meaning
/// here.  `room` is what a pipe holds.
#[derive(Clone)]
struct Servers {
    room: usize,
    open: Arc<AtomicUsize>,
    most: Arc<AtomicUsize>,
    made: Arc<AtomicUsize>,
    down: Arc<AtomicBool>,
}

impl Servers {
    fn new(room: usize) -> Self {
        Self {
            room,
            open: Arc::default(),
            most: Arc::default(),
            made: Arc::default(),
            down: Arc::default(),
        }
    }

    fn made(&self) -> usize {
        self.made.load(Ordering::SeqCst)
    }

    async fn open(&self) -> usize {
        // What was just closed is seen a moment later.
        sleep(Duration::from_millis(5)).await;
        self.open.load(Ordering::SeqCst)
    }

    fn leases(&self, config: LeaseConfig) -> Leases<DuplexStream, usize> {
        let factory = Factory::new(
            self.clone(),
            Login::default(),
            Number,
            ConnectConfig::default(),
        );
        Leases::new(Arc::new(factory), config)
    }
}

impl Dial for Servers {
    type Stream = DuplexStream;

    async fn dial(&self, _: Instant) -> Result<DuplexStream, Error> {
        sleep(Duration::from_millis(1)).await;
        if self.down.load(Ordering::SeqCst) {
            return Err(Error::refused("down"));
        }
        let (ours, theirs) = duplex(self.room);
        let number = self.made.fetch_add(1, Ordering::SeqCst) + 1;
        let open = self.open.fetch_add(1, Ordering::SeqCst) + 1;
        self.most.fetch_max(open, Ordering::SeqCst);
        let count = Arc::clone(&self.open);
        tokio::spawn(async move {
            serve(theirs, number).await;
            count.fetch_sub(1, Ordering::SeqCst);
        });
        Ok(ours)
    }
}

/// One command after the other, the next only when the last is answered.
async fn serve(mut peer: DuplexStream, number: usize) -> Option<()> {
    async fn line(peer: &mut DuplexStream) -> Option<usize> {
        let mut text = String::new();
        loop {
            match peer.read_u8().await.ok()? {
                b'\n' => return text.trim_matches(['*', '$', '\r']).parse().ok(),
                byte => text.push(byte.into()),
            }
        }
    }
    loop {
        let mut words = Vec::new();
        for _ in 0..line(&mut peer).await? {
            let mut word = vec![0; line(&mut peer).await? + 2];
            peer.read_exact(&mut word).await.ok()?;
            word.truncate(word.len() - 2);
            words.push(String::from_utf8(word).unwrap());
        }
        let bulk = |text: &str| format!("${}\r\n{text}\r\n", text.len());
        let answer = match words[0].as_str() {
            "NUMBER" => format!(":{number}\r\n"),
            "SAY" => words[1].replace('_', " ") + "\r\n",
            "SLEEP" => {
                sleep(Duration::from_millis(words[1].parse().unwrap())).await;
                "+OK\r\n".into()
            }
            "PING" => "+PONG\r\n".into(),
            "BYE" => return None,
            "BYE-LATER" => {
                peer.write_all(b"+OK\r\n").await.ok()?;
                sleep(Duration::from_millis(1)).await;
                return None;
            }
            "MORE-LATER" => {
                peer.write_all(b"+OK\r\n").await.ok()?;
                sleep(Duration::from_millis(1)).await;
                "+unasked\r\n".into()
            }
            "ECHO" => bulk(&words[1]),
            _ => "+OK\r\n".into(),
        };
        peer.write_all(answer.as_bytes()).await.ok()?;
    }
}

struct Number;

impl Verify for Number {
    type Identity = usize;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<usize, Error> {
        match connection.run(Request::new("NUMBER")).await?.value() {
            Value::Integer(number) => Ok(usize::try_from(number).unwrap()),
            _ => Err(Error::refused("no number")),
        }
    }
}

fn soon() -> Instant {
    Instant::now() + SECOND
}

type Mine = Leased<DuplexStream, usize>;

/// Run the words of each command in one request.
async fn run(leased: &mut Mine, commands: &[&str]) -> Result<(), Error> {
    let mut request = None;
    for command in commands {
        let mut words = command.split(' ');
        let name = words.next().unwrap();
        let begun = match request.take() {
            None => Request::new(name),
            Some(request) => Request::and(request, name),
        };
        request = Some(begun.args(words));
    }
    leased.run(request.unwrap(), soon()).await.map(drop)
}

fn few(connections: usize) -> LeaseConfig {
    LeaseConfig {
        connections,
        ..LeaseConfig::default()
    }
}

struct Count(AtomicBool);

impl Wake for Count {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

#[test]
fn losing_the_lease_owner_releases_the_only_waiter_without_a_timeout() {
    use std::{pin::pin, task::Poll};

    let runtime = || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .start_paused(true)
            .build()
            .unwrap()
    };
    let owner = runtime();
    let servers = Servers::new(4096);
    let leases = {
        let _entered = owner.enter();
        servers.leases(LeaseConfig {
            waiting: 1,
            ..few(1)
        })
    };
    let caller = runtime();
    let _entered = caller.enter();
    let count = Arc::new(Count(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&count));
    let mut cx = Context::from_waker(&waker);
    let deadline = soon();
    let mut first = pin!(leases.lease(deadline));
    assert!(first.as_mut().poll(&mut cx).is_pending());
    let Poll::Ready(Err(full)) = pin!(leases.lease(deadline)).poll(&mut cx) else {
        panic!("the single waiting slot should be taken");
    };
    assert!(matches!(full.kind(), Kind::Refused(_)));
    assert!(!count.0.load(Ordering::SeqCst));
    drop(owner);
    assert!(count.0.load(Ordering::SeqCst));
    for result in [
        first.poll(&mut cx),
        pin!(leases.lease(deadline)).poll(&mut cx),
    ] {
        let Poll::Ready(Err(error)) = result else {
            panic!("lease should fail immediately");
        };
        assert_eq!(
            (error.kind(), error.stage(), error.sent()),
            (&Kind::Closed, Stage::Lease, Sent::No)
        );
    }
    assert_eq!(servers.made(), 0);
    assert!(Instant::now() < deadline);
}

#[tokio::test(start_paused = true)]
async fn one_connection_serves_one_after_the_other_in_their_order() {
    let servers = Servers::new(4096);
    let leases = servers.leases(few(1));
    let mut order = Vec::new();
    let (sender, mut done) = tokio::sync::mpsc::unbounded_channel();
    for caller in 0..5 {
        let (leases, sender) = (leases.clone(), sender.clone());
        order.push(caller);
        tokio::spawn(async move {
            let mut mine = leases.lease(soon()).await.unwrap();
            assert_eq!(mine.identity(), Some(&1));
            run(&mut mine, &["SLEEP 10"]).await.unwrap();
            sender.send(caller).unwrap();
        });
        sleep(Duration::from_millis(1)).await;
    }
    drop(sender);
    let mut served = Vec::new();
    while let Some(caller) = done.recv().await {
        served.push(caller);
    }
    assert_eq!(served, order);
    assert_eq!((servers.made(), servers.open().await), (1, 1));
    drop(leases);
    assert_eq!(servers.open().await, 0);
}

/// What came too much is seen also by a task that Tokio wants to give way,
/// both when a connection goes to its next caller and between two requests.
#[tokio::test(start_paused = true)]
async fn an_answer_too_many_is_seen_at_the_end_of_a_turn_too() {
    let leases = Servers::new(4096).leases(few(1));
    let mut mine = leases.lease(soon()).await.unwrap();
    run(&mut mine, &["MORE-LATER"]).await.unwrap();
    sleep(Duration::from_millis(2)).await;
    while coop::has_budget_remaining() {
        coop::consume_budget().await;
    }
    let error = run(&mut mine, &["SET b"]).await.unwrap_err();
    assert_eq!((error.sent(), error.kind()), (Sent::No, &Kind::Closed));
}

/// Whoever leaves the line takes the way to wake it along at once.
#[tokio::test(start_paused = true)]
async fn a_caller_that_leaves_the_line_is_not_remembered() {
    let leases = Servers::new(4096).leases(few(1));
    let mine = leases.lease(soon()).await.unwrap();
    let count = Arc::new(Count(AtomicBool::new(false)));
    let waker = Waker::from(Arc::clone(&count));
    let mut waits = Box::pin(leases.lease(soon()));
    let looked = waits.as_mut().poll(&mut Context::from_waker(&waker));
    assert!(looked.is_pending());
    sleep(Duration::from_millis(1)).await;
    drop(waits);
    assert_eq!(Arc::strong_count(&count), 2);
    drop(mine);
    leases.lease(soon()).await.unwrap();
}

/// What ran, and whether the next caller may have the connection.
#[tokio::test(start_paused = true)]
async fn only_a_connection_with_nothing_open_goes_to_the_next() {
    for (requests, clean) in [
        (&[&["GET k"][..]][..], true),
        (&[&["SAY -ERR_no"]], true),
        (&[&["WAIT 1 100"]], true),
        (&[&["BLPOP k 1"]], true),
        (&[&["WATCH k"]], false),
        (&[&["WATCH k"], &["UNWATCH"]], true),
        // This server answers EXEC with a status, which cannot establish
        // that MULTI ended. The transaction schedules replay real shapes.
        (
            &[&["WATCH k"], &["GET k"], &["MULTI", "SET k v", "EXEC"]],
            false,
        ),
        (&[&["watch k"], &["multi"], &["exec"]], false),
        (&[&["MULTI"]], false),
        (&[&["MULTI"], &["SET k v"]], false),
        (&[&["MULTI"], &["DISCARD"]], true),
        // Inside a transaction it is only queued.
        (&[&["WATCH k"], &["MULTI", "UNWATCH"]], false),
        (&[&["MULTI", "EXEC", "WATCH k"]], false),
        (&[&["MULTI", "EXEC", "MULTI", "EXEC"]], false),
    ] {
        let servers = Servers::new(4096);
        let leases = servers.leases(few(1));
        let mut mine = leases.lease(soon()).await.unwrap();
        for request in requests {
            let _ = run(&mut mine, request).await;
        }
        drop(mine);
        let mine = leases.lease(soon()).await.unwrap();
        let expected = if clean { 1 } else { 2 };
        assert_eq!(mine.identity(), Some(&expected), "{requests:?}");
        assert_eq!(servers.open().await, 1, "{requests:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn an_exec_that_failed_leaves_nothing_open_only_if_it_says_so() {
    for (answer, clean) in [
        ("*-1", true),
        ("*0", true),
        ("-EXECABORT_discarded", true),
        ("-ERR_who_knows", false),
    ] {
        let servers = Servers::new(4096);
        let door = Answers(servers.clone(), answer);
        let factory = Factory::new(door, Login::default(), Number, ConnectConfig::default());
        let leases = Leases::new(Arc::new(factory), few(1));
        let mut mine = leases.lease(soon()).await.unwrap();
        run(&mut mine, &["WATCH k"]).await.unwrap();
        let _ = run(&mut mine, &["EXEC"]).await;
        drop(mine);
        let mine = leases.lease(soon()).await.unwrap();
        assert_eq!(mine.identity() == Some(&1), clean, "{answer}");
    }

    /// `EXEC` gets this answer.
    struct Answers(Servers, &'static str);
    impl Dial for Answers {
        type Stream = DuplexStream;
        async fn dial(&self, deadline: Instant) -> Result<DuplexStream, Error> {
            let mut far = self.0.dial(deadline).await?;
            let (ours, mut near) = duplex(4096);
            let answer = self.1.replace('_', " ") + "\r\n";
            tokio::spawn(async move {
                let mut buffer = [0; 1024];
                loop {
                    let count = near.read(&mut buffer).await.unwrap_or(0);
                    if count == 0 {
                        return;
                    }
                    if buffer[..count] == *b"*1\r\n$4\r\nEXEC\r\n" {
                        let _ = near.write_all(answer.as_bytes()).await;
                        continue;
                    }
                    let _ = far.write_all(&buffer[..count]).await;
                    let count = far.read(&mut buffer).await.unwrap_or(0);
                    let _ = near.write_all(&buffer[..count]).await;
                }
            });
            Ok(ours)
        }
    }
}

#[tokio::test(start_paused = true)]
async fn a_request_given_up_takes_its_connection_with_it() {
    let servers = Servers::new(4096);
    let leases = servers.leases(few(1));
    // Dropped while Redis works.
    let mut mine = leases.lease(soon()).await.unwrap();
    let request = Request::new("SLEEP").arg("50");
    assert!(
        timeout(SECOND / 100, mine.run(request, soon()))
            .await
            .is_err()
    );
    let error = run(&mut mine, &["GET k"]).await.unwrap_err();
    assert_eq!((error.kind(), error.sent()), (&Kind::Closed, Sent::No));
    drop(mine);
    // Out of time.
    let mut mine = leases.lease(soon()).await.unwrap();
    assert_eq!(mine.identity(), Some(&2));
    let error = mine
        .run(Request::new("SLEEP").arg("5000"), soon())
        .await
        .unwrap_err();
    assert_eq!((error.timed_out(), error.sent()), (true, Sent::Unknown));
    drop(mine);
    // Closed on the command.
    let mut mine = leases.lease(soon()).await.unwrap();
    assert_eq!(mine.identity(), Some(&3));
    let error = run(&mut mine, &["BYE"]).await.unwrap_err();
    assert_eq!((error.kind(), error.sent()), (&Kind::Closed, Sent::Unknown));
    drop(mine);
    // Too late before it began, and what has no place here: both harmless.
    let mut mine = leases.lease(soon()).await.unwrap();
    assert_eq!(mine.identity(), Some(&4));
    let error = mine.run(Request::new("GET"), Instant::now()).await;
    assert_eq!(error.unwrap_err().sent(), Sent::No);
    for refused in [
        "AUTH x",
        "SELECT 1",
        "SUBSCRIBE x",
        "CLIENT REPLY ON",
        "CLIENT REPLY OFF",
        "CLIENT REPLY SKIP",
        "CLIENT NO-EVICT ON",
        "CLIENT NO-EVICT OFF",
        "CLIENT NO-TOUCH ON",
        "CLIENT NO-TOUCH OFF",
        "CLIENT TRACKING ON",
        "CLIENT CACHING YES",
        "SCRIPT DEBUG YES",
    ] {
        let error = run(&mut mine, &[refused]).await.unwrap_err();
        assert!(matches!(error.kind(), Kind::Refused(_)), "{refused}");
    }
    assert!(matches!(
        mine.run(Request::new("PING"), soon())
            .await
            .unwrap()
            .value(),
        Value::Status(b"PONG")
    ));
    drop(mine);
    let mine = leases.lease(soon()).await.unwrap();
    assert_eq!(mine.identity(), Some(&4));
    // The server that sleeps for five seconds sees it only then.
    sleep(5 * SECOND).await;
    assert_eq!(servers.open().await, 1);
}

#[tokio::test(start_paused = true)]
async fn an_idle_connection_that_ended_or_spoke_is_not_handed_out() {
    for command in ["BYE-LATER", "MORE-LATER"] {
        let servers = Servers::new(4096);
        let leases = servers.leases(few(1));
        let mut mine = leases.lease(soon()).await.unwrap();
        run(&mut mine, &[command]).await.unwrap();
        drop(mine);
        sleep(SECOND / 10).await;
        let mut mine = leases.lease(soon()).await.unwrap();
        assert_eq!(mine.identity(), Some(&2), "{command}");
        // The same while a caller has it: nothing is sent into the void.
        run(&mut mine, &[command]).await.unwrap();
        sleep(SECOND / 10).await;
        let error = run(&mut mine, &["SET k v"]).await.unwrap_err();
        assert_eq!((error.kind(), error.sent()), (&Kind::Closed, Sent::No));
    }
}

#[tokio::test(start_paused = true)]
async fn idle_connections_leave_and_the_one_used_last_goes_first() {
    let servers = Servers::new(4096);
    let leases = servers.leases(few(3));
    let one = leases.lease(soon()).await.unwrap();
    let two = leases.lease(soon()).await.unwrap();
    let three = leases.lease(soon()).await.unwrap();
    drop(one);
    drop(three);
    drop(two);
    assert_eq!(servers.open().await, 3);
    for _ in 0..13 {
        sleep(5 * SECOND).await;
        let mine = leases.lease(soon()).await.unwrap();
        assert_eq!(mine.identity(), Some(&2));
    }
    assert_eq!(servers.open().await, 1);
    sleep(61 * SECOND).await;
    assert_eq!((servers.open().await, servers.made()), (0, 3));
}

#[tokio::test(start_paused = true)]
async fn waiting_is_bounded_and_who_leaves_takes_no_connection_along() {
    let servers = Servers::new(4096);
    let leases = servers.leases(LeaseConfig {
        connections: 1,
        waiting: 2,
        ..LeaseConfig::default()
    });
    let mine = leases.lease(soon()).await.unwrap();
    let wait = |wait: Duration| {
        let leases = leases.clone();
        tokio::spawn(async move { leases.lease(Instant::now() + wait).await })
    };
    let (short, left) = (wait(SECOND / 10), wait(10 * SECOND));
    sleep(SECOND / 100).await;
    let error = leases.lease(soon()).await.unwrap_err();
    assert!(matches!(error.kind(), Kind::Refused(_)), "{error}");
    assert_eq!((error.stage(), error.sent()), (Stage::Lease, Sent::No));
    let error = short.await.unwrap().unwrap_err();
    assert_eq!((error.timed_out(), error.stage()), (true, Stage::Lease));
    left.abort();
    let last = wait(10 * SECOND);
    sleep(SECOND / 100).await;
    drop(mine);
    assert_eq!(last.await.unwrap().unwrap().identity(), Some(&1));
    // At each moment between a connection made and its caller gone.
    let leases = servers.leases(few(1));
    for micros in (0..3_000).step_by(250) {
        let _ = timeout(Duration::from_micros(micros), leases.lease(soon())).await;
    }
    leases.lease(soon()).await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_server_that_is_down_is_told_at_once_and_tried_again_later() {
    let servers = Servers::new(4096);
    let leases = servers.leases(few(2));
    servers.down.store(true, Ordering::SeqCst);
    let start = Instant::now();
    let all: Vec<_> = (0..20)
        .map(|_| {
            let leases = leases.clone();
            tokio::spawn(async move { leases.lease(soon()).await })
        })
        .collect();
    for one in all {
        let error = one.await.unwrap().unwrap_err();
        assert!(matches!(error.kind(), Kind::Refused("down")), "{error}");
    }
    assert!(start.elapsed() < Duration::from_millis(50));
    servers.down.store(false, Ordering::SeqCst);
    leases.lease(soon()).await.unwrap();
}

/// The answers fill the pipe while the request is still on its way.
#[tokio::test(start_paused = true)]
async fn a_long_request_and_its_answers_do_not_wait_for_each_other() {
    for room in [1, 16, 100] {
        let leases = Servers::new(room).leases(few(1));
        let mut mine = leases.lease(soon()).await.unwrap();
        let word = |n: usize| "x".repeat(n * 7);
        let mut request = Request::new("ECHO").arg(word(0));
        for n in 1..60 {
            request = request.and("ECHO").arg(word(n));
        }
        let reply = mine.run(request, soon()).await.unwrap();
        let mut count = 0;
        for (n, value) in reply.values().enumerate() {
            assert!(matches!(value, Value::Bulk(got) if got == word(n).as_bytes()));
            count += 1;
        }
        assert_eq!(count, 60);
    }
}

/// Callers that come, go and give up at random moments: no answer goes
/// astray, there are never too many connections and none is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_storm_loses_no_connection_and_no_answer() {
    let servers = Servers::new(256);
    let leases = servers.leases(few(4));
    let callers: Vec<_> = (0..32_usize)
        .map(|caller| {
            let leases = leases.clone();
            tokio::spawn(async move {
                for round in 0..60_usize {
                    let wait = Duration::from_micros(((caller * 31 + round * 17) % 40 * 50) as u64);
                    let deadline = Instant::now() + 20 * SECOND;
                    let work = async {
                        let mut mine = leases.lease(deadline).await.unwrap();
                        for part in 0..3 {
                            let word = format!("{caller}-{round}-{part}");
                            let request = Request::new("ECHO").arg(&word);
                            let reply = mine.run(request, deadline).await.unwrap();
                            assert!(
                                matches!(reply.value(), Value::Bulk(got) if got == word.as_bytes())
                            );
                        }
                    };
                    if round % 3 == 0 {
                        let _ = timeout(wait, work).await;
                    } else {
                        work.await;
                    }
                }
            })
        })
        .collect();
    for caller in callers {
        timeout(30 * SECOND, caller).await.unwrap().unwrap();
    }
    // A server sees the end of one a moment after the next was made.
    assert!(servers.most.load(Ordering::SeqCst) <= 8);
    // All four places are still there.
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(leases.lease(soon()).await.unwrap());
    }
    drop((held, leases));
    sleep(SECOND / 10).await;
    assert_eq!(servers.open().await, 0);
}
