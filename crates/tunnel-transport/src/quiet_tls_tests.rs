//! Each test talks to a real `tokio_rustls` client, or to rustls itself where
//! the peer has to misbehave.

use std::{
    pin::Pin,
    sync::{Arc, OnceLock},
    task::{Context, Poll},
    time::Duration,
};

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig,
    pki_types::{PrivatePkcs8KeyDer, ServerName},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream, ReadBuf},
    time::timeout,
};

use super::{MAX_UNFINISHED, QuietTlsStream};

const SOON: Duration = Duration::from_secs(20);

fn configs() -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    static CONFIGS: OnceLock<(Arc<ServerConfig>, Arc<ClientConfig>)> = OnceLock::new();
    CONFIGS
        .get_or_init(|| {
            let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("key");
            let certificate = CertificateParams::new(vec!["relay.test".to_owned()])
                .expect("name")
                .self_signed(&key)
                .expect("certificate");
            let mut roots = RootCertStore::empty();
            roots.add(certificate.der().clone()).expect("root");
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let versions = &[&rustls::version::TLS13];
            let server = ServerConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(versions)
                .expect("versions")
                .with_no_client_auth()
                .with_single_cert(
                    vec![certificate.der().clone()],
                    PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                )
                .expect("server");
            let client = ClientConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .expect("versions")
                .with_root_certificates(roots)
                .with_no_client_auth();
            (Arc::new(server), Arc::new(client))
        })
        .clone()
}

/// A client that never offers to resume a session. A server takes each offer
/// only once, so of two servers that get the same bytes only the first could.
fn forgetful() -> Arc<ClientConfig> {
    let mut client = ClientConfig::clone(&configs().1);
    client.resumption = rustls::client::Resumption::disabled();
    Arc::new(client)
}

fn name() -> ServerName<'static> {
    ServerName::try_from("relay.test").expect("name")
}

/// A transport that takes and gives at most `step` bytes at a time.
struct Narrow {
    io: DuplexStream,
    step: usize,
}

impl AsyncRead for Narrow {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let mut piece = vec![0; this.step.min(buf.remaining())];
        let mut read = ReadBuf::new(&mut piece);
        std::task::ready!(Pin::new(&mut this.io).poll_read(cx, &mut read))?;
        buf.put_slice(read.filled());
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for Narrow {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        Pin::new(&mut this.io).poll_write(cx, &data[..data.len().min(this.step)])
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().io).poll_shutdown(cx)
    }
}

type Client = tokio_rustls::client::TlsStream<DuplexStream>;

async fn pair(step: usize, room: usize) -> (QuietTlsStream<Narrow>, Client) {
    let (server, client) = configs();
    let (near, far) = tokio::io::duplex(room);
    let connector = tokio_rustls::TlsConnector::from(client);
    let (server, client) = timeout(SOON, async {
        tokio::join!(
            QuietTlsStream::accept(server, Narrow { io: near, step }),
            connector.connect(name(), far)
        )
    })
    .await
    .expect("in time");
    (server.expect("accepted"), client.expect("connected"))
}

fn pattern(length: usize) -> Vec<u8> {
    (0..length).map(|at| (at * 31 % 251) as u8).collect()
}

/// Nothing is held: no read buffer, no plaintext, no record.
fn assert_empty<IO>(stream: &QuietTlsStream<IO>) {
    let held = [
        stream.unfinished.capacity(),
        stream.plain.bytes.capacity(),
        stream.sealed.bytes.capacity(),
    ];
    assert_eq!(held, [0; 3]);
}

#[tokio::test]
async fn every_size_passes_both_ways_and_leaves_nothing_behind() {
    // Pieces of one byte, less than a header, a record and a bit, and all.
    for (step, room) in [(1, 64), (3, 1024), (16_500, 64 * 1024), (1 << 20, 1 << 20)] {
        let (mut server, mut client) = pair(step, room).await;
        // The handshake's tickets may still wait for room.
        assert!(server.sealed.bytes.capacity() < 1024);
        let largest = if step < 4 { 20_000 } else { 300_000 };
        for size in [1, 2, 125, 16_383, 16_384, 16_385, 65_537, largest] {
            let data = pattern(size.min(largest));
            let length = data.len();
            timeout(SOON, async {
                let sent = async {
                    client.write_all(&data).await.expect("send");
                    client.flush().await.expect("flush");
                    let mut back = vec![0; length];
                    client.read_exact(&mut back).await.expect("back");
                    back
                };
                let echo = async {
                    let mut seen = vec![0; length];
                    server.read_exact(&mut seen).await.expect("read");
                    server.write_all(&seen).await.expect("write");
                    server.flush().await.expect("flush");
                };
                let (back, ()) = tokio::join!(sent, echo);
                assert!(back == data, "{length} bytes in steps of {step}");
            })
            .await
            .unwrap_or_else(|_| panic!("{length} bytes in steps of {step} got stuck"));
            assert_empty(&server);
        }
    }
}

#[tokio::test]
async fn both_sides_send_at_once_through_a_small_transport() {
    let (server, client) = pair(700, 1000).await;
    let data = pattern(2_000_000);
    let (mut server_reads, mut server_writes) = tokio::io::split(server);
    let (mut client_reads, mut client_writes) = tokio::io::split(client);
    let read = async |reads: &mut (dyn AsyncRead + Unpin + Send)| {
        let mut all = vec![0; 2_000_000];
        reads.read_exact(&mut all).await.expect("read");
        all
    };
    timeout(SOON, async {
        let (sent, received, up, down) = tokio::join!(
            async {
                server_writes.write_all(&data).await?;
                server_writes.flush().await
            },
            async {
                client_writes.write_all(&data).await?;
                client_writes.flush().await
            },
            read(&mut server_reads),
            read(&mut client_reads),
        );
        sent.expect("server sends");
        received.expect("client sends");
        assert!(up == data && down == data);
    })
    .await
    .expect("neither side waits for the other");
}

#[tokio::test]
async fn small_pieces_go_out_as_one_record() {
    let (server, client) = configs();
    let (near, mut far) = tokio::io::duplex(1 << 20);
    let mut client = ClientConnection::new(client, name()).expect("client");
    let accepting = tokio::spawn(QuietTlsStream::accept(server, near));
    shake_hands(&mut client, &mut far).await;
    let mut server = accepting.await.expect("task").expect("accepted");
    // The tickets of the handshake.
    take(&mut client, &mut far).await;

    let pieces = [&b"head"[..], b"", b" and ", b"body"].map(std::io::IoSlice::new);
    let count = server.write_vectored(&pieces).await.expect("write");
    assert_eq!(count, 13);
    server.flush().await.expect("flush");
    let mut record = vec![0; 4096];
    let length = far.read(&mut record).await.expect("record");
    // Header, content, type and tag of a single record.
    assert_eq!(length, 5 + 13 + 1 + 16);
    let mut wire = &record[..length];
    client.read_tls(&mut wire).expect("tls");
    client.process_new_packets().expect("valid");
    let mut text = [0; 13];
    std::io::Read::read_exact(&mut client.reader(), &mut text).expect("text");
    assert_eq!(&text, b"head and body");
}

/// Do the client's part of a handshake by hand.
async fn shake_hands(client: &mut ClientConnection, wire: &mut DuplexStream) {
    timeout(SOON, async {
        while client.is_handshaking() || client.wants_write() {
            give(client, wire).await;
            if client.is_handshaking() {
                take(client, wire).await;
            }
        }
    })
    .await
    .expect("a handshake in time");
}

async fn give(client: &mut ClientConnection, wire: &mut DuplexStream) {
    let mut out = Vec::new();
    while client.wants_write() {
        client.write_tls(&mut out).expect("tls");
    }
    wire.write_all(&out).await.expect("write");
}

async fn take(client: &mut ClientConnection, wire: &mut DuplexStream) {
    let mut bytes = vec![0; 64 * 1024];
    let count = wire.read(&mut bytes).await.expect("read");
    let mut rest = &bytes[..count];
    while !rest.is_empty() {
        client.read_tls(&mut rest).expect("tls");
        client.process_new_packets().expect("valid");
    }
}

async fn by_hand() -> (QuietTlsStream<DuplexStream>, ClientConnection, DuplexStream) {
    let (server, client) = configs();
    let (near, mut far) = tokio::io::duplex(1 << 20);
    let mut client = ClientConnection::new(client, name()).expect("client");
    let accepting = tokio::spawn(QuietTlsStream::accept(server, near));
    shake_hands(&mut client, &mut far).await;
    let server = accepting.await.expect("task").expect("accepted");
    take(&mut client, &mut far).await;
    (server, client, far)
}

#[tokio::test]
async fn a_change_of_keys_is_followed_and_answered() {
    let (mut server, mut client, mut wire) = by_hand().await;
    for round in 0..50_u8 {
        client.refresh_traffic_keys().expect("new keys");
        std::io::Write::write_all(&mut client.writer(), &[round; 40]).expect("text");
        give(&mut client, &mut wire).await;
        let mut text = [0; 40];
        timeout(SOON, server.read_exact(&mut text))
            .await
            .expect("in time")
            .expect("read with the new keys");
        assert_eq!(text, [round; 40]);

        // The client asked for new keys on this side too.
        server.write_all(&[round; 9]).await.expect("write");
        server.flush().await.expect("flush");
        assert_empty(&server);
        let mut back = Vec::new();
        while back.len() < 9 {
            timeout(SOON, take(&mut client, &mut wire))
                .await
                .expect("an answer");
            let mut piece = [0; 9];
            if let Ok(count) = std::io::Read::read(&mut client.reader(), &mut piece) {
                back.extend_from_slice(&piece[..count]);
            }
        }
        assert_eq!(back, [round; 9]);
    }
}

/// A peer that only ever changes its keys and never reads must not make this
/// side hold more and more answers.
#[tokio::test]
async fn changes_of_keys_without_an_end_hold_nothing() {
    let (mut server, mut client, mut wire) = by_hand().await;
    let reading = tokio::spawn(async move {
        let mut text = [0; 1];
        let result = server.read(&mut text).await;
        (server, result)
    });
    for _ in 0..5_000 {
        client.refresh_traffic_keys().expect("new keys");
        let mut out = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut out).expect("tls");
        }
        if wire.write_all(&out).await.is_err() {
            break;
        }
    }
    drop(wire);
    let (server, result) = timeout(SOON, reading)
        .await
        .expect("in time")
        .expect("task");
    assert!(result.is_err(), "there was nothing to read");
    assert!(
        server.sealed.bytes.capacity() < 4096,
        "{} bytes of answers",
        server.sealed.bytes.capacity()
    );
}

#[tokio::test]
async fn a_connection_that_is_cut_is_an_error_and_a_closed_one_an_end() {
    let (mut server, client, _) = pair_with_tail().await;
    // Cut: what came is there, then an error, and not an end.
    drop(client);
    let mut all = Vec::new();
    let error = server.read_to_end(&mut all).await.expect_err("cut");
    assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    assert_eq!(all, b"the tail");

    let (mut server, mut client, _) = pair_with_tail().await;
    client.shutdown().await.expect("close");
    let mut all = Vec::new();
    server.read_to_end(&mut all).await.expect("an end");
    assert_eq!(all, b"the tail");
    // This side may still answer, and says goodbye itself.
    server.write_all(b"last word").await.expect("write");
    server.shutdown().await.expect("shutdown");
    let mut last = Vec::new();
    client.read_to_end(&mut last).await.expect("an end too");
    assert_eq!(last, b"last word");
    assert_empty(&server);
    assert!(server.write_all(b"more").await.is_err());
}

async fn pair_with_tail() -> (QuietTlsStream<Narrow>, Client, ()) {
    let (server, mut client) = pair(1 << 20, 1 << 20).await;
    client.write_all(b"the tail").await.expect("write");
    client.flush().await.expect("flush");
    (server, client, ())
}

/// `the_same_traffic_ends_the_same_way_with_tokio_rustls` changes every byte.
#[tokio::test]
async fn a_changed_record_is_refused_and_the_peer_is_told() {
    for place in [3, 4, 5, 20, 40, 60] {
        let (mut server, mut client, mut wire) = by_hand().await;
        std::io::Write::write_all(&mut client.writer(), &[7; 40]).expect("text");
        let mut out = Vec::new();
        client.write_tls(&mut out).expect("tls");
        out[place] ^= 1;
        wire.write_all(&out).await.expect("write");
        // A header that announces more than came waits for the rest.
        wire.write_all(&[0; 600]).await.expect("write");
        let mut text = [0; 40];
        let error = timeout(SOON, server.read(&mut text))
            .await
            .expect("in time")
            .expect_err(&format!("byte {place} was changed"));
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData, "{place}");
        assert_eq!(text, [0; 40], "nothing of it was passed on");
        // And again, for a caller that goes on.
        assert!(server.read(&mut text).await.is_err());
        assert!(server.unfinished.capacity() <= MAX_UNFINISHED);

        let mut alert = [0; 200];
        let length = timeout(SOON, wire.read(&mut alert))
            .await
            .expect("in time")
            .expect("an alert");
        let mut rest = &alert[..length];
        client.read_tls(&mut rest).expect("tls");
        assert!(client.process_new_packets().is_err(), "the peer is told");
    }
}

/// A record twice, one left out, and two in the wrong order.
#[tokio::test]
async fn records_count_only_in_their_order() {
    for order in [&[0, 0][..], &[1], &[1, 0]] {
        let (mut server, mut client, mut wire) = by_hand().await;
        let mut records = Vec::new();
        for text in [b"one", b"two"] {
            std::io::Write::write_all(&mut client.writer(), text).expect("text");
            let mut out = Vec::new();
            client.write_tls(&mut out).expect("tls");
            records.push(out);
        }
        for index in order {
            wire.write_all(&records[*index]).await.expect("write");
        }
        let mut all = Vec::new();
        timeout(SOON, server.read_to_end(&mut all))
            .await
            .expect("in time")
            .expect_err("refused");
        let expected: &[u8] = if order[0] == 0 { b"one" } else { b"" };
        assert_eq!(all, expected, "{order:?}");
    }
}

#[tokio::test]
async fn a_record_that_never_ends_holds_no_more_than_a_record() {
    let (mut server, _client, mut wire) = by_hand().await;
    // The largest that TLS 1.3 allows, all but its last byte.
    let length = 16_384 + 256;
    let mut record = vec![0x17, 3, 3];
    record.extend_from_slice(&u16::try_from(length).expect("length").to_be_bytes());
    record.resize(5 + length - 1, 0);
    for byte in record.chunks(97) {
        wire.write_all(byte).await.expect("write");
        let mut text = [0; 1];
        let waits = timeout(Duration::from_millis(1), server.read(&mut text)).await;
        assert!(waits.is_err(), "there is nothing to read yet");
    }
    assert!(server.unfinished.len() > 16_000);
    assert!(
        server.unfinished.capacity() <= 2 * 16_645,
        "{} bytes for one record",
        server.unfinished.capacity()
    );
}

#[tokio::test]
async fn a_failed_handshake_says_why() {
    let (server, _) = configs();
    let bad: [&[u8]; 3] = [b"GET / HTTP/1.1\r\n\r\n", &[0x16, 3, 1, 0xff, 0xff], b""];
    for bytes in bad {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        far.write_all(bytes).await.expect("write");
        far.shutdown().await.expect("shutdown");
        let Err(error) = timeout(SOON, QuietTlsStream::accept(server.clone(), near))
            .await
            .expect("in time")
        else {
            panic!("accepted {bytes:?}");
        };
        let inside = error
            .get_ref()
            .is_some_and(|inner| inner.is::<rustls::Error>());
        assert_eq!(inside, !bytes.is_empty(), "{error:?}");
    }
}

/// Dropped in the middle, by a deadline or because the exit has gone.
#[tokio::test]
async fn a_handshake_can_be_given_up_at_any_byte() {
    let (server, client) = configs();
    for given in [0, 1, 5, 100, 400] {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let mut hello = Vec::new();
        ClientConnection::new(client.clone(), name())
            .expect("client")
            .write_tls(&mut hello)
            .expect("tls");
        far.write_all(&hello[..given.min(hello.len() - 1)])
            .await
            .expect("write");
        let accept = QuietTlsStream::accept(server.clone(), near);
        assert!(timeout(Duration::from_millis(5), accept).await.is_err());
    }
}

/// What a caller sees of a connection: its plaintext, and how it ended.
#[derive(Debug, Eq, PartialEq)]
struct Outcome {
    text: Vec<u8>,
    end: Option<(std::io::ErrorKind, String)>,
    /// How many bytes the peer was sent after the handshake.
    answer: usize,
}

async fn outcome(mut server: impl AsyncRead + Unpin, mut wire: DuplexStream) -> Outcome {
    let mut text = Vec::new();
    let end = timeout(SOON, server.read_to_end(&mut text))
        .await
        .expect("in time")
        .err()
        .map(|error| {
            // rustls ends one of its texts with a link to its manual.
            let text = error.to_string();
            let text = text.split(": https://").next().unwrap_or_default();
            (error.kind(), text.to_owned())
        });
    drop(server);
    let mut answer = Vec::new();
    let _ = wire.read_to_end(&mut answer).await;
    Outcome {
        text,
        end,
        answer: answer.len(),
    }
}

/// What the client does after the handshake.
#[derive(Clone, Copy, Debug)]
enum Traffic {
    /// Records of these texts, then a goodbye.
    Whole,
    /// Cut off after so many bytes, without a goodbye.
    Cut(usize),
    /// One bit of this byte is changed.
    Changed(usize, u8),
    /// More bytes after the goodbye.
    AfterTheEnd,
    /// The client gives up with an alert between two records.
    Alert,
    /// New keys between two records.
    NewKeys,
    /// The largest record there is, and one byte more than that.
    Largest,
    TooLong,
    /// Records without content.
    Empty(usize),
}

/// The bytes on the wire. They are the client's own, so both servers get the
/// same traffic, each under the keys of its own handshake.
fn traffic(kind: Traffic, client: &mut ClientConnection) -> Vec<u8> {
    let mut wire = Vec::new();
    let mut say = |client: &mut ClientConnection, text: &[u8]| {
        std::io::Write::write_all(&mut client.writer(), text).expect("text");
        while client.wants_write() {
            client.write_tls(&mut wire).expect("tls");
        }
    };
    match kind {
        Traffic::Largest => say(client, &pattern(16_384)),
        Traffic::TooLong => {}
        _ => say(client, b"first"),
    }
    match kind {
        Traffic::NewKeys => client.refresh_traffic_keys().expect("new keys"),
        Traffic::Alert => {
            // What it can't make sense of makes it send one.
            let mut nonsense = &[
                0x17, 3, 3, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ][..];
            client.read_tls(&mut nonsense).expect("tls");
            assert!(client.process_new_packets().is_err());
            while client.wants_write() {
                client.write_tls(&mut wire).expect("tls");
            }
            return wire;
        }
        Traffic::TooLong => {
            let length = 16_384 + 256 + 1;
            wire.extend_from_slice(&[0x17, 3, 3]);
            wire.extend_from_slice(&u16::try_from(length).expect("length").to_be_bytes());
            wire.resize(5 + length, 0);
            return wire;
        }
        Traffic::Empty(count) => {
            // An empty record can't be made with this client. One whose
            // content is only its type is refused or not by both alike.
            wire.extend(std::iter::repeat_n([0x17, 3, 3, 0, 0], count).flatten());
            return wire;
        }
        _ => {}
    }
    let mut say = |client: &mut ClientConnection, text: &[u8]| {
        std::io::Write::write_all(&mut client.writer(), text).expect("text");
        while client.wants_write() {
            client.write_tls(&mut wire).expect("tls");
        }
    };
    say(client, b"and the second");
    client.send_close_notify();
    say(client, b"");
    match kind {
        Traffic::Cut(length) => wire.truncate(length),
        Traffic::Changed(place, bit) => wire[place] ^= 1 << bit,
        Traffic::AfterTheEnd => {
            wire.extend_from_slice(b"no TLS at all, and long enough for a header")
        }
        _ => {}
    }
    wire
}

async fn send(kind: Traffic, step: usize, client: &mut ClientConnection, wire: &mut DuplexStream) {
    let bytes = traffic(kind, client);
    for piece in bytes.chunks(step) {
        if wire.write_all(piece).await.is_err() {
            break;
        }
        if step < bytes.len() {
            // Twice, because `join!` takes turns with who goes first: the
            // server has then read this piece before the next one comes.
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
        }
    }
    // The end of the stream: the kernel's, not TLS's.
    let _ = wire.shutdown().await;
}

async fn quiet_outcome(kind: Traffic, step: usize) -> Outcome {
    let (server, mut client, mut wire) = by_hand().await;
    let (outcome, ()) = tokio::join!(
        async {
            let (near, _) = tokio::io::duplex(1);
            outcome(server, near).await
        },
        send(kind, step, &mut client, &mut wire)
    );
    with_answer(outcome, wire).await
}

async fn usual_outcome(kind: Traffic, step: usize) -> Outcome {
    let (server, client) = configs();
    let (near, mut far) = tokio::io::duplex(1 << 20);
    let mut client = ClientConnection::new(client, name()).expect("client");
    let accepting = tokio::spawn(tokio_rustls::TlsAcceptor::from(server).accept(near));
    shake_hands(&mut client, &mut far).await;
    let server = accepting.await.expect("task").expect("accepted");
    take(&mut client, &mut far).await;
    let (outcome, ()) = tokio::join!(
        async {
            let (near, _) = tokio::io::duplex(1);
            outcome(server, near).await
        },
        send(kind, step, &mut client, &mut far)
    );
    with_answer(outcome, far).await
}

async fn with_answer(mut outcome: Outcome, mut wire: DuplexStream) -> Outcome {
    let mut answer = Vec::new();
    let _ = wire.read_to_end(&mut answer).await;
    outcome.answer = answer.len();
    outcome
}

/// `tokio_rustls` is the measure: whatever a client does, a caller of either
/// stream reads the same bytes and gets the same end, and the client is told as
/// much.
#[tokio::test]
async fn the_same_traffic_ends_the_same_way_with_tokio_rustls() {
    // Two records and the goodbye: 27 + 36 + 24 bytes.
    const LENGTH: usize = 87;
    let mut cases = vec![
        Traffic::Whole,
        Traffic::AfterTheEnd,
        Traffic::Alert,
        Traffic::NewKeys,
        Traffic::Largest,
        Traffic::TooLong,
        Traffic::Empty(1),
        Traffic::Empty(40),
    ];
    cases.extend((0..=LENGTH).map(Traffic::Cut));
    cases.extend((0..LENGTH).flat_map(|place| [0, 7].map(|bit| Traffic::Changed(place, bit))));
    for kind in cases {
        let long = matches!(kind, Traffic::Largest | Traffic::TooLong);
        // Byte by byte, because `tokio_rustls` drops a good record when a bad
        // one comes in the same read. This stream always passes it on first.
        let usual = usual_outcome(kind, if long { usize::MAX } else { 1 }).await;
        // All in one read, one byte at a time, and pieces that end inside of a
        // header and of a tag.
        for step in [usize::MAX, 1, 7, 29] {
            if long && step < 29 {
                continue;
            }
            assert_eq!(quiet_outcome(kind, step).await, usual, "{kind:?} by {step}");
        }
    }
}

/// A client that kept a ticket from a listener with early data, and sends some
/// to one without. It must not reach the caller, and the connection goes on.
#[tokio::test]
async fn early_data_is_never_passed_on() {
    let (plain, client) = configs();
    let mut generous = ServerConfig::clone(&plain);
    generous.max_early_data_size = 1024;
    let mut strict = ServerConfig::clone(&plain);
    strict.session_storage = generous.session_storage.clone();
    assert_eq!(strict.max_early_data_size, 0);
    let mut client = ClientConfig::clone(&client);
    client.enable_early_data = true;
    let client = Arc::new(client);

    for round in 0..2 {
        let (near, mut far) = tokio::io::duplex(1 << 20);
        let mut session = ClientConnection::new(client.clone(), name()).expect("client");
        if round == 0 {
            let config = Arc::new(generous.clone());
            let accepting = tokio::spawn(tokio_rustls::TlsAcceptor::from(config).accept(near));
            shake_hands(&mut session, &mut far).await;
            let _server = accepting.await.expect("task").expect("accepted");
            take(&mut session, &mut far).await;
            continue;
        }
        let mut early = session.early_data().expect("the ticket allows it");
        std::io::Write::write_all(&mut early, b"too early").expect("early");
        let accepting = tokio::spawn(QuietTlsStream::accept(Arc::new(strict.clone()), near));
        shake_hands(&mut session, &mut far).await;
        assert!(!session.is_early_data_accepted());
        let mut server = accepting.await.expect("task").expect("accepted");
        std::io::Write::write_all(&mut session.writer(), b"in time").expect("text");
        session.send_close_notify();
        give(&mut session, &mut far).await;
        let mut all = Vec::new();
        timeout(SOON, server.read_to_end(&mut all))
            .await
            .expect("in time")
            .expect("read");
        assert_eq!(all, b"in time");
    }
}

/// Random numbers that a failure can be repeated with.
struct Random(u64);

impl Random {
    fn below(&mut self, end: usize) -> usize {
        // SplitMix64.
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let value = value ^ (value >> 31);
        usize::try_from(value % u64::try_from(end).expect("end")).expect("below")
    }
}

/// What a client sends in one round, made from `seed` alone: texts of all
/// sizes, new keys and perhaps a goodbye. Then somebody on the way may lose,
/// repeat, swap, change, cut or add something.
fn mangled(seed: u64, client: &mut ClientConnection) -> Vec<u8> {
    let random = &mut Random(seed);
    let mut records = Vec::new();
    for _ in 0..random.below(12) {
        if random.below(5) == 0 {
            client.refresh_traffic_keys().expect("new keys");
        } else {
            let largest = [1, 2, 40, 300, 16_384, 40_000][random.below(6)];
            let text = pattern(1 + random.below(largest));
            std::io::Write::write_all(&mut client.writer(), &text).expect("text");
        }
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).expect("tls");
        }
        records.push(wire);
    }
    if random.below(2) == 0 {
        client.send_close_notify();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).expect("tls");
        records.push(wire);
    }
    let count = records.len().max(1);
    match random.below(8) {
        0 if !records.is_empty() => drop(records.remove(random.below(count))),
        1 if !records.is_empty() => {
            let again = records[random.below(count)].clone();
            records.insert(random.below(count), again);
        }
        2 if !records.is_empty() => records.swap(random.below(count), random.below(count)),
        _ => {}
    }
    let mut wire = records.concat();
    if !wire.is_empty() {
        let place = random.below(wire.len());
        match random.below(8) {
            0 => wire.truncate(place),
            1 => wire[place] ^= 1 << random.below(8),
            2 => {
                let extra: Vec<_> = (0..random.below(40))
                    .map(|_| u8::try_from(random.below(256)).expect("byte"))
                    .collect();
                wire.splice(place..place, extra);
            }
            _ => {}
        }
    }
    wire
}

async fn serve_mangled(seed: u64, quiet: bool, piece: impl Fn(&mut Random) -> usize) -> Outcome {
    let (server, client) = configs();
    let (near, mut far) = tokio::io::duplex(1 << 20);
    let mut client = ClientConnection::new(client, name()).expect("client");
    let acceptor = super::TlsAcceptor::new(server, quiet);
    let accepting = tokio::spawn(acceptor.accept(near));
    shake_hands(&mut client, &mut far).await;
    let server = accepting.await.expect("task").expect("accepted");
    take(&mut client, &mut far).await;
    let wire = mangled(seed, &mut client);
    let random = &mut Random(!seed);
    let (outcome, ()) = tokio::join!(
        async {
            let (near, _) = tokio::io::duplex(1);
            outcome(server, near).await
        },
        async {
            let mut rest = &wire[..];
            while !rest.is_empty() {
                let (now, later) = rest.split_at(piece(random).clamp(1, rest.len()));
                if far.write_all(now).await.is_err() {
                    break;
                }
                rest = later;
                tokio::task::yield_now().await;
                tokio::task::yield_now().await;
            }
            let _ = far.shutdown().await;
        }
    );
    with_answer(outcome, far).await
}

/// A small fuzzer. `QUIET_TLS_SECONDS=300` lets it run that long, and
/// `QUIET_TLS_SEED` starts it elsewhere or repeats a failure.
#[tokio::test]
async fn random_traffic_ends_the_same_way_with_tokio_rustls() {
    let number = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
    let seconds = number("QUIET_TLS_SECONDS").unwrap_or(0);
    let mut seed = number("QUIET_TLS_SEED").unwrap_or(1);
    let until = std::time::Instant::now() + Duration::from_secs(seconds);
    let (mut rounds, mut clean, mut refused) = (0_u64, 0_u64, 0_u64);
    while rounds < 30 || std::time::Instant::now() < until {
        // Byte by byte, so that it never reads the end of a good record
        // together with the start of a bad one and drops both.
        let usual = serve_mangled(seed, false, |_| 1).await;
        let largest = [2, 30, 5_000, 1 << 20][Random(seed ^ 0xabcd).below(4)];
        let quiet = serve_mangled(seed, true, |random| 1 + random.below(largest)).await;
        assert_eq!(quiet.end, usual.end, "seed {seed}");
        assert!(
            quiet.text == usual.text,
            "seed {seed}: {} bytes of plaintext, not {}",
            quiet.text.len(),
            usual.text.len()
        );
        assert_eq!(quiet.answer, usual.answer, "seed {seed}");
        rounds += 1;
        clean += u64::from(usual.end.is_none());
        refused += u64::from(
            usual
                .end
                .as_ref()
                .is_some_and(|(kind, _)| *kind == std::io::ErrorKind::InvalidData),
        );
        seed += 1;
    }
    eprintln!("{rounds} rounds, {clean} ended well, {refused} were refused, last seed {seed}");
    assert!(clean > 0 && refused > 0);
}

/// The client's side of one handshake in which one of its flights is damaged
/// on the way. Says how the server's side ended, and whether it sent anything
/// after that. A damaged `hello` is all that its client says: the bytes of each
/// ClientHello are random, their order too, so both servers get the same one.
async fn damaged_handshake(
    seed: u64,
    quiet: bool,
    hello: &[u8],
) -> (Option<(std::io::ErrorKind, String)>, bool) {
    let random = &mut Random(seed);
    let server = configs().0;
    let (near, mut far) = tokio::io::duplex(1 << 20);
    let mut client = ClientConnection::new(forgetful(), name()).expect("client");
    let accepting = tokio::spawn(super::TlsAcceptor::new(server, quiet).accept(near));
    let damaged = random.below(2);
    let place = random.below(3000);
    let (act, bit, piece) = (random.below(4), random.below(8), 1 + random.below(700));
    for flight in 0..4 {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).expect("tls");
        }
        let mut last = !client.is_handshaking();
        if flight == damaged && flight == 0 {
            wire = hello.to_vec();
        }
        if flight == damaged && !wire.is_empty() {
            let place = place % wire.len();
            match act {
                0 => {
                    wire.truncate(place);
                    last = true;
                }
                1 => wire[place] ^= 1 << bit,
                2 => drop(wire.splice(place..place, [0x16; 9])),
                _ => wire.extend_from_slice(&[0x16; 9]),
            }
        }
        for now in wire.chunks(piece) {
            if far.write_all(now).await.is_err() {
                break;
            }
            tokio::task::yield_now().await;
        }
        if last {
            break;
        }
        let mut answer = vec![0; 1 << 16];
        // A server that waits for more says nothing.
        let wait = timeout(Duration::from_millis(20), far.read(&mut answer)).await;
        let Ok(Ok(count @ 1..)) = wait else { break };
        if damaged == 0 {
            break;
        }
        let mut rest = &answer[..count];
        while !rest.is_empty() {
            if client.read_tls(&mut rest).is_err() || client.process_new_packets().is_err() {
                break;
            }
        }
    }
    let _ = far.shutdown().await;
    let accepted = timeout(SOON, accepting)
        .await
        .expect("in time")
        .expect("task");
    let end = accepted.as_ref().err().map(|error| {
        let inside = error
            .get_ref()
            .and_then(|inner| inner.downcast_ref::<rustls::Error>());
        (error.kind(), format!("{inside:?}"))
    });
    drop(accepted);
    let mut rest = Vec::new();
    let _ = far.read_to_end(&mut rest).await;
    (end, !rest.is_empty())
}

/// The same for the handshake: whatever is done to a client's part of it, both
/// refuse it for the same reason or both accept it.
#[tokio::test]
async fn a_damaged_handshake_ends_the_same_way_with_tokio_rustls() {
    let number = |name: &str| std::env::var(name).ok()?.parse::<u64>().ok();
    let seconds = number("QUIET_TLS_SECONDS").unwrap_or(0);
    let mut seed = number("QUIET_TLS_SEED").unwrap_or(1);
    let until = std::time::Instant::now() + Duration::from_secs(seconds);
    let (mut rounds, mut accepted) = (0_u64, 0_u64);
    while rounds < 300 || std::time::Instant::now() < until {
        let mut hello = Vec::new();
        ClientConnection::new(forgetful(), name())
            .expect("client")
            .write_tls(&mut hello)
            .expect("tls");
        let usual = damaged_handshake(seed, false, &hello).await;
        let quiet = damaged_handshake(seed, true, &hello).await;
        assert_eq!(quiet, usual, "seed {seed}");
        rounds += 1;
        accepted += u64::from(usual.0.is_none());
        seed += 1;
    }
    eprintln!("{rounds} handshakes, {accepted} accepted, last seed {seed}");
    assert!(accepted > 0 && accepted < rounds);
}

/// Thousands of records of one byte, all in a few reads.
#[tokio::test]
async fn very_small_records_come_through_whole() {
    let (mut server, mut client, mut wire) = by_hand().await;
    let text = pattern(20_000);
    let mut bytes = Vec::new();
    for byte in &text {
        std::io::Write::write_all(&mut client.writer(), &[*byte]).expect("text");
        client.write_tls(&mut bytes).expect("tls");
    }
    let (sent, all) = tokio::join!(wire.write_all(&bytes), async {
        let mut all = vec![0; text.len()];
        timeout(SOON, server.read_exact(&mut all))
            .await
            .expect("in time")
            .expect("read");
        all
    });
    sent.expect("sent");
    assert!(all == text);
    assert_empty(&server);
}

/// All exits of a relay can wake in the same moment. What a stream needs to
/// read lies on the stack of the thread that reads, so a crowd holds nothing
/// more than its members' unsent answers, and nothing at all afterwards.
#[tokio::test]
async fn a_crowd_that_wakes_at_once_holds_nothing_after_it() {
    const CROWD: usize = 500;
    let text = pattern(3_000);
    let mut crowd = Vec::with_capacity(CROWD);
    for _ in 0..CROWD {
        crowd.push(pair(usize::MAX, 64 * 1024).await);
    }
    for round in 0..3 {
        for (server, client) in &mut crowd {
            assert_empty(server);
            client.write_all(&text).await.expect("sent");
            client.flush().await.expect("flushed");
        }
        // Everything is there before the first of them reads.
        let mut read = vec![0; text.len()];
        for (server, _) in &mut crowd {
            server.read_exact(&mut read).await.expect("whole");
            assert_eq!(read, text, "round {round}");
            assert_empty(server);
            server.write_all(&text).await.expect("answered");
            server.flush().await.expect("flushed");
            assert_empty(server);
        }
        for (_, client) in &mut crowd {
            client.read_exact(&mut read).await.expect("an answer");
            assert_eq!(read, text, "round {round}");
        }
    }
}

/// A reader and a writer in two tasks. The transport remembers one waker for
/// writes, and the reader sends too: it must not take the writer's place.
#[tokio::test]
async fn a_reader_in_another_task_leaves_the_writer_its_wake_up() {
    let up = pattern(200_000);
    let down = pattern(400_000);
    for step in [700, usize::MAX] {
        let (server, client) = pair(step, 4 * 1024).await;
        let (mut from_client, mut to_client) = tokio::io::split(server);
        let (mut from_server, mut to_server) = tokio::io::split(client);
        let (sent, received) = (down.clone(), up.clone());
        let writer = tokio::spawn(async move {
            to_client.write_all(&sent).await.expect("written");
            to_client.flush().await.expect("flushed");
            to_client
        });
        let reader = tokio::spawn(async move {
            let mut read = vec![0; received.len()];
            from_client.read_exact(&mut read).await.expect("read");
            assert_eq!(read, received);
            from_client
        });
        // The writer has no room by now, and the reader is woken many times.
        tokio::time::sleep(Duration::from_millis(20)).await;
        timeout(SOON, to_server.write_all(&up))
            .await
            .expect("the reader reads on")
            .expect("sent");
        to_server.flush().await.expect("flushed");
        let mut read = vec![0; down.len()];
        timeout(SOON, from_server.read_exact(&mut read))
            .await
            .expect("the writer was woken")
            .expect("whole");
        assert_eq!(read, down);
        let to_client = timeout(SOON, writer).await.expect("in time").expect("task");
        let from_client = timeout(SOON, reader).await.expect("in time").expect("task");
        assert_empty(&from_client.unsplit(to_client));
    }
}

/// A writer that gave up doesn't keep the reader from sending what it owes.
#[tokio::test]
async fn a_writer_that_gave_up_holds_nothing_back() {
    let (mut server, mut client) = pair(usize::MAX, 4 * 1024).await;
    let gave_up = timeout(Duration::from_millis(20), async {
        server.write_all(&pattern(300_000)).await
    });
    assert!(gave_up.await.is_err(), "the test needs a full transport");
    assert!(server.writer.is_some());
    // The server only reads now. What it had accepted still arrives.
    let mut read = vec![0; 60_000];
    let (_, all) = tokio::join!(
        timeout(Duration::from_millis(300), server.read_u8()),
        timeout(SOON, client.read_exact(&mut read)),
    );
    all.expect("it arrives").expect("whole");
    assert_eq!(read, pattern(60_000));
}
