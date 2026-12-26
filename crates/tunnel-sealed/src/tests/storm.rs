//! Many exchanges at once over a relay that does its worst at a moment of
//! chance.  Whatever it does, a service gets each request once, whole and in
//! order, and an app gets the answer to its own request or an error.

use std::collections::{HashMap, VecDeque};

use futures_util::{SinkExt, StreamExt};
use tokio::sync::{Semaphore, watch};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message as Frame, handshake},
};

use super::*;
use crate::{FIRST, FIRST_READ, pass::PASS};

/// Enough for each act in each direction some ten times, in a few seconds.
const TRIALS: u64 = 600;
const AT_ONCE: usize = 48;
const PATIENCE: Duration = Duration::from_secs(3);

/// Numbers that a failure can be repeated with.
struct Chance(u64);

impl Chance {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 >> 16).unwrap() % end
    }
}

/// What a relay does to one TLS record that it carries, or around it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Act {
    // Within its rights: the exchange has to work all the same.
    Split,
    Join,
    Pause,
    Chatter,
    // Not within them.
    Drop,
    Repeat,
    Swap,
    Flip,
    Retype,
    Shorten,
    Cut,
    Stall,
    Reflect,
    Older,
    Foreign,
}

const ACTS: [Act; 15] = [
    Act::Split,
    Act::Join,
    Act::Pause,
    Act::Chatter,
    Act::Drop,
    Act::Repeat,
    Act::Swap,
    Act::Flip,
    Act::Retype,
    Act::Shorten,
    Act::Cut,
    Act::Stall,
    Act::Reflect,
    Act::Older,
    Act::Foreign,
];

impl Act {
    const fn harmless(self) -> bool {
        matches!(self, Self::Split | Self::Join | Self::Pause | Self::Chatter)
    }
}

/// What went by in either direction, for this relay to use again.
type Seen = Arc<watch::Sender<[Vec<Vec<u8>>; 2]>>;

struct Way {
    act: Act,
    /// The record it is done to.
    at: usize,
    chance: Chance,
    from_app: bool,
    here: Seen,
    /// Of another connection to the same machine.
    foreign: Seen,
}

impl Way {
    fn one_of(&mut self, records: &Seen, from_app: bool) -> Vec<u8> {
        let records = records.borrow();
        let records = &records[usize::from(from_app)];
        match records.len() {
            0 => vec![0x17, 3, 3, 0, 1, 0],
            count => records[self.chance.below(count)].clone(),
        }
    }

    async fn carry<S>(
        mut self,
        mut from: futures_util::stream::SplitStream<WebSocketStream<S>>,
        mut to: futures_util::stream::SplitSink<WebSocketStream<DuplexStream>, Frame>,
    ) where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let mut bytes = VecDeque::new();
        let mut count = 0;
        let mut held: Option<Vec<u8>> = None;
        loop {
            // A record to be joined with the next waits for it only so long.
            let wait = if self.act == Act::Join && held.is_some() {
                Duration::from_millis(20)
            } else {
                Duration::MAX
            };
            let message = match tokio::time::timeout(wait, from.next()).await {
                Ok(Some(Ok(message))) => message,
                Ok(_) => break,
                Err(_) => {
                    let alone = held.take().unwrap_or_default();
                    if to.send(Frame::binary(alone)).await.is_err() {
                        return;
                    }
                    continue;
                }
            };
            // The answers to its pings are its own.
            if let Frame::Binary(piece) = message {
                bytes.extend(piece);
            }
            while bytes.len() >= 5 {
                let whole = 5 + (usize::from(bytes[3]) << 8 | usize::from(bytes[4]));
                if bytes.len() < whole {
                    break;
                }
                let record: Vec<u8> = bytes.drain(..whole).collect();
                let now = count == self.at;
                count += 1;
                self.here
                    .send_modify(|here| here[usize::from(self.from_app)].push(record.clone()));
                let mut out: Vec<Frame> = Vec::new();
                if let Some(earlier) = held.take() {
                    if self.act == Act::Join {
                        out.push(Frame::binary([earlier, record].concat()));
                    } else {
                        out.extend([record, earlier].map(Frame::binary));
                    }
                } else if !now {
                    out.push(Frame::binary(record));
                } else {
                    let place = self.chance.below(record.len());
                    match self.act {
                        Act::Split => {
                            let some = record.len().min(200);
                            out.extend(
                                record[..some].iter().map(|byte| Frame::binary(vec![*byte])),
                            );
                            out.push(Frame::binary(record[some..].to_vec()));
                        }
                        Act::Join | Act::Swap => held = Some(record),
                        Act::Pause => {
                            tokio::time::sleep(Duration::from_millis(150)).await;
                            out.push(Frame::binary(record));
                        }
                        Act::Chatter => {
                            for _ in 0..50 {
                                out.push(Frame::text("a relay says anything"));
                                out.push(Frame::Ping(vec![1; 100].into()));
                                out.push(Frame::binary(Vec::new()));
                            }
                            out.push(Frame::binary(record));
                        }
                        Act::Drop => {}
                        Act::Repeat => out.extend([record.clone(), record].map(Frame::binary)),
                        Act::Flip => {
                            let mut record = record;
                            record[place] ^= 1 << self.chance.below(8);
                            out.push(Frame::binary(record));
                        }
                        Act::Retype => {
                            let mut record = record;
                            record[0] = 0x14 + u8::try_from(self.chance.below(5)).unwrap();
                            out.push(Frame::binary(record));
                        }
                        Act::Shorten => {
                            // A record that is whole again, only shorter.
                            let kept = place.max(6);
                            let mut record = record[..kept.min(record.len())].to_vec();
                            let length = u16::try_from(record.len() - 5).unwrap().to_be_bytes();
                            record[3..5].copy_from_slice(&length);
                            out.push(Frame::binary(record));
                        }
                        Act::Cut => {
                            let _ = to.send(Frame::binary(record[..place].to_vec())).await;
                            let _ = to.close().await;
                            return;
                        }
                        Act::Stall => {
                            // It says nothing, and never that it left.
                            std::future::pending::<()>().await;
                        }
                        Act::Reflect => {
                            let other = self.one_of(&self.here.clone(), !self.from_app);
                            out.extend([other, record].map(Frame::binary));
                        }
                        Act::Older => {
                            let older = self.one_of(&self.here.clone(), self.from_app);
                            out.extend([older, record].map(Frame::binary));
                        }
                        Act::Foreign => {
                            let foreign = self.one_of(&self.foreign.clone(), self.from_app);
                            out.push(Frame::binary(foreign));
                        }
                    }
                }
                for frame in out {
                    if to.send(frame).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = to.close().await;
    }
}

/// A relay of its own for one connection: a WebSocket on either side, and what
/// the app said with its request goes along.
async fn relay(app: DuplexStream, machine: DuplexStream, ways: [Way; 2]) {
    let limits = Some(link::limits());
    let mut request = format!("ws://{HOST}{PATH}").into_client_request().unwrap();
    let answer = |asked: &handshake::server::Request, mut said: handshake::server::Response| {
        for name in [FIRST, PASS] {
            if let Some(value) = asked.headers().get(name) {
                request.headers_mut().insert(name, value.clone());
                let read = FIRST_READ.parse().unwrap();
                said.headers_mut().insert(FIRST, read);
            }
        }
        Ok(said)
    };
    let Ok(app) = tokio_tungstenite::accept_hdr_async_with_config(app, answer, limits).await else {
        return;
    };
    let Ok((machine, _)) =
        tokio_tungstenite::client_async_with_config(request, machine, limits).await
    else {
        return;
    };
    let (to_app, from_app) = app.split();
    let (to_machine, from_machine) = machine.split();
    let [up, down] = ways;
    // One that ends leaves the other to end by itself.
    tokio::join!(
        up.carry(from_app, to_machine),
        down.carry(from_machine, to_app)
    );
}

/// What the service got, by the name of its trial, in order.
type Got = Arc<watch::Sender<HashMap<String, Vec<(usize, u64)>>>>;

fn sum(body: &[u8]) -> u64 {
    body.iter().fold(0xcbf2_9ce4_8422_2325, |sum, byte| {
        (sum ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// A service that keeps what arrived whole.
async fn service(got: Got) -> LoopbackOrigin {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            let got = got.clone();
            let answer =
                hyper::service::service_fn(move |request: Request<hyper::body::Incoming>| {
                    let got = got.clone();
                    async move {
                        let path = request.uri().path().to_owned();
                        let body = request.into_body().collect().await?.to_bytes();
                        let (_, rest) = path.split_once('/').unwrap();
                        let (trial, number) = rest.split_once('/').unwrap();
                        let entry = (number.parse().unwrap(), sum(&body));
                        got.send_modify(|got| got.entry(trial.to_owned()).or_default().push(entry));
                        let said = format!("{path} {}", entry.1);
                        // Of some size too, and different for each.
                        let said = said.repeat(1 + body.len() / 64);
                        Ok::<_, hyper::Error>(http::Response::new(Full::new(Bytes::from(said))))
                    }
                });
            tokio::spawn(
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), answer),
            );
        }
    });
    LoopbackOrigin::new("127.0.0.1", port).unwrap()
}

struct Trial {
    name: String,
    act: Act,
    from_app: bool,
    at: usize,
    /// What it asked for, by its number.
    sent: Vec<u64>,
    /// How many answers it took for good.
    answered: usize,
}

async fn trial(
    machine: Arc<Machine>,
    key: Arc<AppKey>,
    foreign: Seen,
    room: Arc<Semaphore>,
    seed: u64,
) -> Trial {
    // Half of them say who they are with their request, and of the others the
    // machine has room for a few at once.
    let stranger = seed % 8 >= 4;
    let _place = if stranger {
        Some(room.acquire().await.unwrap())
    } else {
        None
    };
    let mut chance = Chance(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let act = ACTS[chance.below(ACTS.len())];
    let from_app = chance.below(2) == 0;
    let at = chance.below(14);
    let here = Seen::default();
    let way = |app: bool, seed: u64| Way {
        act,
        at: if app == from_app { at } else { usize::MAX },
        chance: Chance(seed | 1),
        from_app: app,
        here: here.clone(),
        foreign: foreign.clone(),
    };
    let ways = [way(true, seed), way(false, !seed)];
    let (app, near) = duplex(1 << 16);
    let (far, end) = duplex(1 << 16);
    let carrying = tokio::spawn(relay(near, far, ways));
    let fingerprint = machine.fingerprint();
    let served = tokio::spawn(async move { machine.serve_websocket(end, HOST).await });
    let mut done = Trial {
        name: format!("{seed}"),
        act,
        from_app,
        at,
        sent: Vec::new(),
        answered: 0,
    };
    let exchange = async {
        let app = if stranger {
            open_as_stranger(app, fingerprint, &key).await
        } else {
            open(app, fingerprint, &key, None).await
        };
        let mut app = app.ok()?;
        for number in 0..4 {
            let size = [0, 700, 20_000, 90_000][chance.below(4)];
            let body: String = (0..size)
                .map(|_| char::from(b'a' + u8::try_from(chance.below(26)).unwrap()))
                .collect();
            let sum = sum(body.as_bytes());
            done.sent.push(sum);
            let path = format!("/{seed}/{number}");
            let request = Request::post(format!("https://{HOST}{path}"))
                .body(super::body(&body))
                .unwrap();
            let answer = app.send(request).await.ok()?;
            if answer.status() != StatusCode::OK {
                return None;
            }
            let said = answer.into_body().collect().await.ok()?.to_bytes();
            let wanted = format!("{path} {sum}").repeat(1 + size / 64);
            assert!(
                said == wanted.as_bytes(),
                "seed {seed}: {act:?} changed an answer"
            );
            done.answered += 1;
        }
        Some(())
    };
    let _ = tokio::time::timeout(PATIENCE, exchange).await;
    // Both ends see the relay go.
    carrying.abort();
    let ended = tokio::time::timeout(PATIENCE, served).await;
    assert!(
        ended.is_ok(),
        "seed {seed}: {act:?} left the machine waiting"
    );
    done
}

#[tokio::test(flavor = "multi_thread")]
async fn a_relay_at_its_worst_changes_nothing_unseen() {
    let first = std::env::var("SEALED_STORM_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| u64::from(uuid::Uuid::new_v4().as_fields().0));
    let trials = std::env::var("SEALED_STORM_TRIALS")
        .ok()
        .and_then(|trials| trials.parse().ok())
        .unwrap_or(TRIALS);
    println!("SEALED_STORM_SEED={first}");
    let got = Got::default();
    let directory = tempfile::tempdir().unwrap();
    let store = Store::in_state(directory.path());
    let machine = Machine::open(store.clone(), service(got.clone()).await, |_| {}).unwrap();
    machine.at(HOST).await.unwrap();
    let machine = Arc::new(machine);
    // Several, because one app has only so many connections at once.
    let keys: Vec<_> = (0..4)
        .map(|_| {
            let key = Arc::new(AppKey::generate().unwrap());
            let secret = store.invite(HOUR).unwrap().unwrap().secret();
            store
                .redeem(&secret, key.id(), &key.pass_key(), "storm")
                .unwrap()
                .unwrap();
            key
        })
        .collect();

    // Another connection of the first app, for its records.
    let foreign = Seen::default();
    let (app, mut kept, _served) = {
        let (app, near) = duplex(1 << 16);
        let (far, end) = duplex(1 << 16);
        let quiet = |app: bool| Way {
            act: Act::Pause,
            at: usize::MAX,
            chance: Chance(1),
            from_app: app,
            here: foreign.clone(),
            foreign: foreign.clone(),
        };
        let carried = tokio::spawn(relay(near, far, [quiet(true), quiet(false)]));
        let machine = machine.clone();
        (
            app,
            carried,
            tokio::spawn(async move { machine.serve_websocket(end, HOST).await }),
        )
    };
    let mut http = open(app, machine.fingerprint(), &keys[0], None)
        .await
        .unwrap();
    let request = Request::post(format!("https://{HOST}/foreign/0"))
        .body(body("x"))
        .unwrap();
    http.http.send_request(request).await.unwrap();
    drop(http);
    let _ = (&mut kept).await;

    // Some fewer than there is, for those the machine still has to let go.
    let room = Arc::new(Semaphore::new(crate::room::STRANGERS - 4));
    let mut running = tokio::task::JoinSet::new();
    let mut all = Vec::new();
    for seed in first..first + trials {
        let key = keys[usize::try_from(seed % 4).unwrap()].clone();
        running.spawn(trial(
            machine.clone(),
            key,
            foreign.clone(),
            room.clone(),
            seed,
        ));
        if running.len() == AT_ONCE {
            all.push(running.join_next().await.unwrap().unwrap());
        }
    }
    while let Some(done) = running.join_next().await {
        all.push(done.unwrap());
    }

    let got = got.borrow();
    let mut by_act: HashMap<String, (usize, usize)> = HashMap::new();
    for trial in &all {
        let Trial {
            name,
            act,
            from_app,
            at,
            sent,
            answered,
        } = trial;
        let what = format!("seed {name}: {act:?} at {at}, from the app: {from_app}");
        let none = Vec::new();
        let arrived = got.get(name).unwrap_or(&none);
        // Each once, in order, and as it was sent.
        for (place, (number, sum)) in arrived.iter().enumerate() {
            assert_eq!(place, *number, "{what}");
            assert_eq!(sent.get(place), Some(sum), "{what}");
        }
        assert!(arrived.len() >= *answered, "{what}");
        if act.harmless() {
            assert_eq!(*answered, 4, "{what}");
        }
        let count = by_act.entry(format!("{act:?}")).or_default();
        count.0 += 1;
        count.1 += usize::from(*answered == 4);
    }
    println!("{by_act:?}");
    // Nobody is left inside.
    assert_eq!(machine.room.guests(), 0);
}
