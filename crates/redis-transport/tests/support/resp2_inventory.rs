use std::{sync::Arc, time::Duration};

use redis_transport::{
    ConnectConfig, Dial, Error, Factory, Fresh, Kind, LeaseConfig, Leases, Login, Place, Reply,
    Request, Sent, Shared, SharedConfig, Stage, Value, Verify, share_verified,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex},
    sync::mpsc,
    time::{Instant, timeout, timeout_at},
};

const SECOND: Duration = Duration::from_secs(1);
const QUIET_WINDOW: Duration = Duration::from_millis(5);
const SENTINEL: &[u8] = b"\0resp2\r\n\xff";

const GENERIC_REFUSALS: &[&[&str]] = &[
    &["AUTH", "synthetic"],
    &["SELECT", "0"],
    &["HELLO"],
    &["HELLO", "2"],
    &["HELLO", "3"],
    &["CLIENT", "SETNAME", "synthetic"],
    &["CLIENT", "SETINFO", "LIB-NAME", "synthetic"],
    &["ASKING"],
    &["READONLY"],
    &["READWRITE"],
    &["MONITOR"],
    &["SUBSCRIBE", "channel"],
    &["PSUBSCRIBE", "pattern"],
    &["SSUBSCRIBE", "shard"],
    &["UNSUBSCRIBE"],
    &["PUNSUBSCRIBE"],
    &["SUNSUBSCRIBE"],
    &["SYNC"],
    &["PSYNC", "?", "-1"],
    &["REPLCONF", "capa", "eof"],
    &["RESET"],
    &["QUIT"],
    &["SHUTDOWN"],
    &["CLIENT", "REPLY", "ON"],
    &["CLIENT", "REPLY", "OFF"],
    &["CLIENT", "REPLY", "SKIP"],
    &["CLIENT", "TRACKING", "ON"],
    &["CLIENT", "TRACKING", "OFF"],
    &["CLIENT", "CACHING", "YES"],
    &["CLIENT", "CACHING", "NO"],
    &["CLIENT", "NO-EVICT", "ON"],
    &["CLIENT", "NO-EVICT", "OFF"],
    &["CLIENT", "NO-TOUCH", "ON"],
    &["CLIENT", "NO-TOUCH", "OFF"],
    &["CLIENT", "CAPA", "REDIRECT"],
    &["CLIENT", "IMPORT-SOURCE", "ON"],
    &["CLIENT", "IMPORT-SOURCE", "OFF"],
    &["SCRIPT", "DEBUG", "YES"],
    &["SCRIPT", "DEBUG", "NO"],
];

type Entry = (String, Place);

/// Exercise each advertised generic entry on an in-memory production path.
pub(super) async fn exercise(entries: &[Entry]) {
    let shared = entries
        .iter()
        .filter(|(_, place)| *place == Place::Shared)
        .count();
    let leased = entries
        .iter()
        .filter(|(_, place)| *place == Place::Leased)
        .count();
    assert!(shared > 0, "COMMAND inventory has no shared entries");
    assert!(leased > 0, "COMMAND inventory has no leased entries");

    exercise_shared(entries).await;
    exercise_leased(entries).await;
    println!(
        "RESP2 synthetic framing: {shared} shared and {leased} leased COMMAND entries; exact wire and reply order verified"
    );
}

fn request_pipeline(entries: &[Entry], lane: Place, start: &[u8], end: &[u8]) -> Request {
    let mut request = Request::new("PING").arg(start);
    for (name, place) in entries {
        if *place != lane {
            continue;
        }
        let mut words = name.split('|');
        let verb = words.next().expect("COMMAND entry has a name");
        request = request.and(verb).args(words).arg(SENTINEL);
    }
    request.and("PING").arg(end)
}

/// Independently format expected RESP2 bytes; this intentionally does not use
/// the production request encoder or its encoded-size accounting.
fn expected_pipeline(entries: &[Entry], lane: Place, start: &[u8], end: &[u8]) -> (Vec<u8>, usize) {
    let mut wire = Vec::new();
    append_expected_command(&mut wire, &[b"PING", start]);
    let mut commands = 1;
    for (name, place) in entries {
        if *place != lane {
            continue;
        }
        let mut fields: Vec<_> = name.split('|').map(str::as_bytes).collect();
        fields.push(SENTINEL);
        append_expected_command(&mut wire, &fields);
        commands += 1;
    }
    append_expected_command(&mut wire, &[b"PING", end]);
    (wire, commands + 1)
}

fn append_expected_command(wire: &mut Vec<u8>, fields: &[&[u8]]) {
    wire.extend_from_slice(format!("*{}\r\n", fields.len()).as_bytes());
    for field in fields {
        wire.extend_from_slice(format!("${}\r\n", field.len()).as_bytes());
        wire.extend_from_slice(field);
        wire.extend_from_slice(b"\r\n");
    }
}

fn encode_replies(commands: usize) -> Vec<u8> {
    let mut wire = Vec::new();
    for reply in 0..commands {
        wire.extend_from_slice(format!(":{reply}\r\n").as_bytes());
    }
    wire
}

async fn respond_exact(
    mut peer: DuplexStream,
    expected: Vec<u8>,
    replies: Vec<u8>,
    deadline: Instant,
) -> DuplexStream {
    let mut received = vec![0; expected.len()];
    timeout_at(deadline, peer.read_exact(&mut received))
        .await
        .expect("synthetic responder read deadline")
        .expect("synthetic responder read");
    assert_eq!(received, expected, "production RESP2 request bytes");
    timeout_at(deadline, peer.write_all(&replies))
        .await
        .expect("synthetic responder write deadline")
        .expect("synthetic responder write");
    peer
}

fn assert_associated(reply: Reply, expected: usize, lane: &str) {
    let actual: Vec<_> = reply.values().collect();
    assert_eq!(actual.len(), expected, "{lane} reply count");
    for (index, actual) in actual.into_iter().enumerate() {
        match actual {
            Value::Integer(number) => assert_eq!(number, index as i64, "{lane} reply {index}"),
            other => panic!("{lane} reply {index} had unexpected shape: {other:?}"),
        }
    }
}

async fn exercise_shared(entries: &[Entry]) {
    let start = b"inventory-shared-start";
    let end = b"inventory-shared-end";
    let request = request_pipeline(entries, Place::Shared, start, end);
    assert_eq!(request.place(), Place::Shared);
    let (expected, commands) = expected_pipeline(entries, Place::Shared, start, end);
    let config = SharedConfig {
        queue_commands: commands,
        queue_bytes: expected.len(),
        ..SharedConfig::default()
    };
    let (client, peer) = duplex(64 * 1024);
    let shared = share_verified(client, config);
    let deadline = Instant::now() + 5 * SECOND;
    let responder = tokio::spawn(respond_exact(
        peer,
        expected,
        encode_replies(commands),
        deadline,
    ));
    let reply = timeout_at(deadline, shared.run(request, deadline))
        .await
        .expect("shared inventory request deadline")
        .expect("shared inventory request");
    let mut peer = responder.await.expect("shared responder task");
    assert_associated(reply, commands, "shared");
    let too_large = Request::new("PING").arg(vec![b'x'; config.queue_bytes]);
    let deadline = Instant::now() + SECOND;
    let error = timeout_at(deadline, shared.run(too_large, deadline))
        .await
        .expect("shared size-bound deadline")
        .expect_err("shared request exceeded its exact byte budget");
    assert_eq!(
        (error.kind(), error.stage(), error.sent()),
        (&Kind::TooLarge, Stage::Check, Sent::No)
    );
    assert_quiet(&mut peer, "shared size-bound").await;
    refuse_without_write_shared(&shared, &mut peer).await;
}

async fn exercise_leased(entries: &[Entry]) {
    let start = b"inventory-leased-start";
    let end = b"inventory-leased-end";
    let request = request_pipeline(entries, Place::Leased, start, end);
    assert_eq!(request.place(), Place::Leased);
    let (expected, commands) = expected_pipeline(entries, Place::Leased, start, end);

    let (send_peer, mut peers) = mpsc::unbounded_channel();
    let factory = Arc::new(Factory::new(
        SyntheticDial(send_peer),
        Login::default(),
        SyntheticIdentity,
        ConnectConfig::default(),
    ));
    let leases = Leases::new(
        factory,
        LeaseConfig {
            connections: 1,
            waiting: 1,
            ..LeaseConfig::default()
        },
    );
    let deadline = Instant::now() + 5 * SECOND;
    let mut lease = timeout_at(deadline, leases.lease(deadline))
        .await
        .expect("synthetic lease deadline")
        .expect("synthetic lease");
    let peer = timeout_at(deadline, peers.recv())
        .await
        .expect("synthetic peer deadline")
        .expect("synthetic peer");
    let responder = tokio::spawn(respond_exact(
        peer,
        expected,
        encode_replies(commands),
        deadline,
    ));
    let reply = timeout_at(deadline, lease.run(request, deadline))
        .await
        .expect("leased inventory request deadline")
        .expect("leased inventory request");
    let mut peer = responder.await.expect("leased responder task");
    assert_associated(reply, commands, "leased");
    refuse_without_write_leased(&mut lease, &mut peer).await;
}

fn refusal(words: &[&str]) -> Request {
    Request::new(words[0]).args(words[1..].iter().copied())
}

fn refusal_pipeline() -> Request {
    let mut cases = GENERIC_REFUSALS.iter();
    let first = cases.next().expect("generic mode refusal cases");
    let mut request = refusal(first);
    assert!(matches!(request.place(), Place::Setup | Place::Refused));
    for words in cases {
        let one = refusal(words);
        assert!(matches!(one.place(), Place::Setup | Place::Refused));
        request = request.and(words[0]).args(words[1..].iter().copied());
    }
    assert_eq!(request.place(), Place::Refused);
    request
}

async fn refuse_without_write_shared(shared: &Shared, peer: &mut DuplexStream) {
    let deadline = Instant::now() + SECOND;
    let error = timeout_at(deadline, shared.run(refusal_pipeline(), deadline))
        .await
        .expect("shared refusal deadline")
        .expect_err("generic shared mode request was accepted");
    assert!(matches!(error.kind(), Kind::Refused(_)));
    assert_eq!((error.stage(), error.sent()), (Stage::Check, Sent::No));
    assert_quiet(peer, "shared").await;
}

async fn refuse_without_write_leased(
    lease: &mut redis_transport::Leased<DuplexStream, ()>,
    peer: &mut DuplexStream,
) {
    let deadline = Instant::now() + SECOND;
    let error = timeout_at(deadline, lease.run(refusal_pipeline(), deadline))
        .await
        .expect("leased refusal deadline")
        .expect_err("generic leased mode request was accepted");
    assert!(matches!(error.kind(), Kind::Refused(_)));
    assert_eq!((error.stage(), error.sent()), (Stage::Check, Sent::No));
    assert_quiet(peer, "leased").await;
}

async fn assert_quiet(peer: &mut DuplexStream, lane: &str) {
    let probe = timeout(QUIET_WINDOW, peer.read_u8()).await;
    assert!(
        probe.is_err(),
        "generic {lane} request wrote to its socket: {probe:?}"
    );
}

struct SyntheticDial(mpsc::UnboundedSender<DuplexStream>);

impl Dial for SyntheticDial {
    type Stream = DuplexStream;

    async fn dial(&self, _: Instant) -> Result<Self::Stream, Error> {
        let (client, peer) = duplex(64 * 1024);
        self.0
            .send(peer)
            .map_err(|_| Error::refused("synthetic responder closed"))?;
        Ok(client)
    }
}

struct SyntheticIdentity;

impl Verify for SyntheticIdentity {
    type Identity = ();

    async fn verify(&self, _: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        Ok(())
    }
}
