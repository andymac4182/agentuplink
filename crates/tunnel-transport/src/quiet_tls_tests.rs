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

const SOON: Duration = Duration::from_secs(5);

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
    assert!(!matches!(stream.send, super::SendState::Waiting(_)));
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
    let data = pattern(32_768);
    let (mut server_reads, mut server_writes) = tokio::io::split(server);
    let (mut client_reads, mut client_writes) = tokio::io::split(client);
    let read = async |reads: &mut (dyn AsyncRead + Unpin + Send)| {
        let mut all = vec![0; 32_768];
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
    by_hand_over(std::convert::identity).await
}

async fn by_hand_over<IO: AsyncRead + AsyncWrite + Unpin>(
    wrap: impl FnOnce(DuplexStream) -> IO,
) -> (QuietTlsStream<IO>, ClientConnection, DuplexStream) {
    let (server, client) = configs();
    let (near, mut far) = tokio::io::duplex(1 << 16);
    let mut client = ClientConnection::new(client, name()).expect("client");
    let (server, ()) = tokio::join!(
        QuietTlsStream::accept(server, wrap(near)),
        shake_hands(&mut client, &mut far),
    );
    let server = server.expect("accepted");
    timeout(SOON, take(&mut client, &mut far))
        .await
        .expect("tickets");
    (server, client, far)
}

#[tokio::test]
async fn a_change_of_keys_is_followed_and_answered() {
    let (mut server, mut client, mut wire) = by_hand().await;
    for round in 0..3_u8 {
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
async fn repeated_changes_of_keys_keep_replies_bounded() {
    let (mut server, mut client, mut wire) = by_hand().await;
    let reading = tokio::spawn(async move {
        let mut text = [0; 1];
        let result = server.read(&mut text).await;
        (server, result)
    });
    for _ in 0..32 {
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
async fn a_short_record_prefix_survives_pending_and_reuses_only_its_tail() {
    let (mut server, mut client, mut wire) = by_hand().await;
    let plain = pattern(16_384);
    let records = [0, 1, 2].map(|_| {
        std::io::Write::write_all(&mut client.writer(), &plain).expect("send");
        let mut record = Vec::new();
        client.write_tls(&mut record).expect("record");
        record
    });
    let prefix = 79;
    let mut output = vec![0; plain.len()];
    wire.write_all(&records[0]).await.expect("first record");
    wire.write_all(&records[1][..prefix])
        .await
        .expect("short prefix");
    server.read_exact(&mut output).await.expect("first reply");
    assert!(output == plain);
    assert_eq!(server.unfinished, records[1][..prefix]);
    let allocation = server.unfinished.as_ptr();
    {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut read = ReadBuf::new(&mut output);
        for _ in 0..2 {
            assert!(
                Pin::new(&mut server)
                    .poll_read(&mut cx, &mut read)
                    .is_pending()
            );
            assert!(read.filled().is_empty());
            assert_eq!(server.unfinished, records[1][..prefix]);
        }
    }
    wire.write_all(&records[1][prefix..])
        .await
        .expect("second tail");
    wire.write_all(&records[2][..prefix])
        .await
        .expect("next prefix");
    server.read_exact(&mut output).await.expect("second reply");
    assert!(output == plain);
    assert_eq!(server.unfinished, records[2][..prefix]);
    assert_eq!(allocation, server.unfinished.as_ptr());
    wire.write_all(&records[2][prefix..])
        .await
        .expect("third tail");
    server.read_exact(&mut output).await.expect("third reply");
    assert!(output == plain);
    assert_empty(&server);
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
        let mut read = ReadBuf::new(&mut text);
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(
            Pin::new(&mut server)
                .poll_read(&mut cx, &mut read)
                .is_pending()
        );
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
        let mut accept = std::pin::pin!(QuietTlsStream::accept(server.clone(), near));
        let mut cx = Context::from_waker(std::task::Waker::noop());
        assert!(accept.as_mut().poll(&mut cx).is_pending());
    }
}

#[tokio::test]
async fn resumed_connections_share_the_verified_peer_chain() {
    async fn connect(server: Arc<ServerConfig>, client: Arc<ClientConfig>) -> ClientConnection {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let mut session = ClientConnection::new(client, name()).expect("client");
        let (accepted, ()) = tokio::join!(
            QuietTlsStream::accept(server, near),
            shake_hands(&mut session, &mut far),
        );
        let _server = accepted.expect("accepted");
        timeout(SOON, take(&mut session, &mut far))
            .await
            .expect("ticket");
        session
    }

    let (server, client) = configs();
    let mut server = ServerConfig::clone(&server);
    server.send_tls13_tickets = 1;
    server.session_storage = rustls::server::ServerSessionMemoryCache::new(4);
    let server = Arc::new(server);
    let mut client = ClientConfig::clone(&client);
    client.resumption = rustls::client::Resumption::in_memory_sessions(1);
    let client = Arc::new(client);

    let original = connect(server.clone(), client.clone()).await;
    assert!(matches!(
        original.handshake_kind(),
        Some(rustls::HandshakeKind::Full | rustls::HandshakeKind::FullWithHelloRetryRequest)
    ));
    let verified = original.peer_certificates().expect("verified chain");
    assert!(!verified.is_empty());

    for _ in 0..2 {
        let resumed = connect(server.clone(), client.clone()).await;
        assert_eq!(
            resumed.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
        let received = resumed.peer_certificates().expect("resumed chain");
        assert_eq!(received, verified);
        assert_eq!(received.as_ptr(), verified.as_ptr());
    }
}

/// A client that kept a ticket from a listener with early data, and sends some
/// to one without. It must not reach the caller, and the connection goes on.
#[tokio::test]
async fn early_data_is_never_passed_on() {
    let (plain, client) = configs();
    let mut generous = ServerConfig::clone(&plain);
    generous.max_early_data_size = 1024;
    generous.session_storage = rustls::server::ServerSessionMemoryCache::new(32);
    let mut strict = ServerConfig::clone(&plain);
    strict.session_storage = generous.session_storage.clone();
    assert_eq!(strict.max_early_data_size, 0);
    let mut client = ClientConfig::clone(&client);
    // Other tests use the same server name and may cache tickets that
    // disallow early data. Only this test's ticket should feed round two.
    client.resumption = rustls::client::Resumption::in_memory_sessions(1);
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

#[path = "quiet_tls_send_tests.rs"]
mod send;
