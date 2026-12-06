//! Task row E1-06: the client library against a relay behind a TLS
//! terminator.
//!
//! The deployment under test is the embedded one in miniature.  A TLS
//! listener with **no** client authentication stands where the load balancer
//! does; it hands each decrypted connection to the relay's
//! `EmbeddedIngress::serve_io`, as the host web server does.  No client
//! certificate can reach the relay, so the real `tunnel_client::connect`
//! must prove the device key in the protocol, on the control socket and on
//! the data socket, before the session reaches ready.
//!
//! One relay, the memory catalog, no peer listener: this is the client's
//! half.  Sockets landing on different instances are the three-instance
//! harness's (E1-10).
//!
//! Every certificate and key is generated at test time.

// The fixtures this drives are Unix-only, like the rest of this crate.
#![cfg(unix)]

use std::{
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::{
    WebSocketStream, client_async,
    tungstenite::{Message, client::IntoClientRequest, http::HeaderValue},
};
use tower::ServiceExt;
use tunnel_catalog::{ApprovedJwk, Catalog, MemoryCatalog, OidcConfig, OidcVerifier};
use tunnel_client::{
    ClientError, ConnectConfig, ConnectOptions, ConnectionConfig, CredentialConfig, DeviceAuth,
    LocalExport, LocalExportKind,
    credentials::{CredentialError, PinnedCredentials},
};
use tunnel_protocol::frame::{Frame, FrameKind};
use tunnel_relay::{
    DeviceKeyProofConfig, EmbeddedIngress, EmbeddedOptions, ListenerSocketOptions, Relay,
    RelayOptions, RunningRelay,
};
use tunnel_test_harness::{DeviceFixture, FixturePki, FixtureTopology, OidcFixture};

const BUDGET: Duration = Duration::from_secs(20);
const CANARY: &str = "e1-06-canary:";
const PREFIX: &str = "/tunnel";

struct Deployment {
    running: RunningRelay,
    ingress: EmbeddedIngress,
    /// The TLS terminator's address: what a device dials.
    terminator: SocketAddr,
    catalog: Arc<MemoryCatalog>,
    pki: FixturePki,
    topology: FixtureTopology,
    oidc: OidcFixture,
}

/// Start an embedded relay that accepts key proofs bound to `hostnames`,
/// behind a TLS terminator on loopback.
async fn deploy(hostnames: &[&str]) -> Deployment {
    deploy_tapped(hostnames, None).await
}

/// [`deploy`], with the terminator reporting what crosses each device
/// connection to `tap` when one is given.
async fn deploy_tapped(hostnames: &[&str], tap: Option<mpsc::UnboundedSender<Seen>>) -> Deployment {
    let pki = FixturePki::new().expect("PKI");
    let topology = FixtureTopology::new(&pki).expect("topology");
    let oidc = OidcFixture::new("https://issuer.e1.test/", "agent-tunnel-e1").expect("OIDC");
    let catalog = Arc::new(MemoryCatalog::new());
    catalog
        .seed_fixture(&topology.catalog_fixture(&oidc).expect("catalog fixture"))
        .await
        .expect("seed catalog");
    let verifier = Arc::new(
        OidcVerifier::new(
            OidcConfig::new(
                oidc.issuer.clone(),
                [oidc.audience.clone()],
                vec![
                    ApprovedJwk::from_rsa_pem(
                        oidc.key_id.clone(),
                        oidc.public_key_pem().as_bytes(),
                    )
                    .expect("approved key"),
                ],
            )
            .expect("OIDC config"),
        )
        .expect("verifier"),
    );
    let running = Relay::start_embedded(
        RelayOptions::new(verifier),
        catalog.clone(),
        None,
        ListenerSocketOptions::default(),
        EmbeddedOptions {
            device_key_proof: DeviceKeyProofConfig::new(
                pki.device_ca.certificate_pem.as_bytes(),
                hostnames,
            )
            .expect("key proof configuration"),
            path_prefix: Some(PREFIX.to_owned()),
            max_connections: 64,
        },
    )
    .await
    .expect("embedded relay");
    let ingress = running.embedded().expect("ingress").clone();

    // The TLS terminator: a server certificate, and no client authentication
    // at all -- a client certificate offered here goes nowhere.
    let server = pki.issue_server("localhost").expect("server certificate");
    let tls = tunnel_transport::load_server_config_from_pem(
        server.certificate_pem.as_bytes(),
        server.private_key_pem.as_bytes(),
        None,
    )
    .expect("terminator TLS");
    let acceptor = TlsAcceptor::from(tls);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let terminator = listener.local_addr().expect("address");
    let handed = ingress.clone();
    tokio::spawn(async move {
        let mut connection = 0_usize;
        while let Ok((stream, _)) = listener.accept().await {
            connection += 1;
            let acceptor = acceptor.clone();
            let ingress = handed.clone();
            let tap = tap.clone();
            tokio::spawn(async move {
                if let Ok(stream) = acceptor.accept(stream).await {
                    assert!(
                        stream.get_ref().1.peer_certificates().is_none(),
                        "the terminator must not have received a client certificate"
                    );
                    let _ = match tap {
                        Some(seen) => {
                            ingress
                                .serve_io(Tapped::new(stream, connection, seen))
                                .await
                        }
                        None => ingress.serve_io(stream).await,
                    };
                }
            });
        }
    });
    Deployment {
        running,
        ingress,
        terminator,
        catalog,
        pki,
        topology,
        oidc,
    }
}

impl Deployment {
    fn device(&self) -> &DeviceFixture {
        &self.topology.devices_a[0]
    }

    fn service(&self) -> uuid::Uuid {
        self.topology.service_ids[&self.device().id]
    }

    /// A client profile whose credentials exist only in memory.
    fn client(&self, connection: ConnectionConfig) -> ConnectConfig {
        let device = self.device();
        let pinned = PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            self.pki.server_ca.certificate_pem.as_bytes(),
        )
        .expect("in-memory credentials");
        let config = ConnectConfig {
            device_id: device.id.to_string(),
            relay_url: format!(
                "wss://localhost:{}{PREFIX}/v1/tunnel/control",
                self.terminator.port()
            ),
            credentials: CredentialConfig {
                pinned: Some(pinned),
                // Paths that name nothing: a pinned profile reads no file.
                client_certificate: "/nonexistent/e1-06/device-cert.pem".into(),
                client_key: "/nonexistent/e1-06/device-key.pem".into(),
                server_ca: "/nonexistent/e1-06/server-ca.pem".into(),
            },
            exports: [(
                self.service().to_string(),
                LocalExport {
                    kind: LocalExportKind::Echo,
                    device_canary: Some(CANARY.to_owned()),
                    mcp: None,
                    acp: None,
                    cua: None,
                    fs: None,
                },
            )]
            .into_iter()
            .collect(),
            connection,
            ..ConnectConfig::default()
        };
        config.validate().expect("valid client profile");
        config
    }

    /// One consumer echo through the relay's router, as the host forwards a
    /// plain request.  Returns the status and body.
    async fn echo(&self, body: &'static [u8]) -> (StatusCode, Vec<u8>) {
        let token = self
            .oidc
            .issue(&self.topology.consumers_a[0].name)
            .expect("consumer token");
        let request = Request::builder()
            .method("POST")
            .uri(format!(
                "{PREFIX}/v1/devices/{}/services/{}/echo",
                self.device().id,
                self.service()
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::from(body))
            .expect("request");
        let response = timeout(BUDGET, self.ingress.router().oneshot(request))
            .await
            .expect("echo answered in time")
            .expect("the router is infallible");
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .expect("body")
            .to_bytes()
            .to_vec();
        (status, body)
    }
}

/// The public echo stream subprotocol.
const ECHO_STREAM_SUBPROTOCOL: &str = "agent-tunnel.echo.v1";

impl Deployment {
    /// Open one consumer echo stream on a connection handed to the relay, as
    /// the host hands in an upgrade.
    async fn echo_stream(&self) -> WebSocketStream<DuplexStream> {
        let token = self
            .oidc
            .issue(&self.topology.consumers_a[0].name)
            .expect("consumer token");
        let (host_side, relay_side) = tokio::io::duplex(64 * 1024);
        let ingress = self.ingress.clone();
        tokio::spawn(async move { ingress.serve_io(relay_side).await });
        let mut request = format!(
            "ws://localhost{PREFIX}/v1/devices/{}/services/{}/stream",
            self.device().id,
            self.service()
        )
        .into_client_request()
        .expect("request");
        request.headers_mut().insert(
            "authorization",
            HeaderValue::from_str(&format!("Bearer {token}")).expect("bearer"),
        );
        request.headers_mut().insert(
            "sec-websocket-protocol",
            HeaderValue::from_static(ECHO_STREAM_SUBPROTOCOL),
        );
        let (stream, response) = timeout(BUDGET, client_async(request, host_side))
            .await
            .expect("stream upgrade answered in time")
            .expect("stream upgrade accepted");
        assert_eq!(response.status().as_u16(), 101);
        stream
    }
}

/// Send one length-prefixed echo record on a consumer stream and return the
/// body of the record that comes back.
async fn stream_round_trip(stream: &mut WebSocketStream<DuplexStream>, body: &[u8]) -> Vec<u8> {
    let mut record = u32::try_from(body.len())
        .expect("record length")
        .to_be_bytes()
        .to_vec();
    record.extend_from_slice(body);
    stream
        .send(Message::Binary(record.into()))
        .await
        .expect("send the record");
    let mut answer = Vec::new();
    timeout(BUDGET, async {
        loop {
            match stream.next().await.expect("stream open").expect("frame") {
                Message::Binary(bytes) => {
                    answer.extend_from_slice(&bytes);
                    if answer.len() >= 4 {
                        let declared =
                            u32::from_be_bytes([answer[0], answer[1], answer[2], answer[3]]);
                        if answer.len() - 4 >= declared as usize {
                            assert_eq!(answer.len() - 4, declared as usize, "one whole record");
                            return;
                        }
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                other => panic!("expected the echoed record, got {other:?}"),
            }
        }
    })
    .await
    .expect("the record is echoed in time");
    answer.split_off(4)
}

/// What the terminator saw cross one device connection, in the order the
/// relay read or wrote it.
#[derive(Debug)]
struct Seen {
    connection: usize,
    from_device: bool,
    wire: Wire,
}

#[derive(Debug)]
enum Wire {
    /// The first line of the upgrade request or of its response.
    Head(String),
    Ping,
    Pong,
    Binary(Vec<u8>),
    /// Any other WebSocket frame: text, or the closing handshake.
    Other,
}

/// One direction of a WebSocket connection, parsed just far enough to name
/// each frame: the HTTP head, then unfragmented frames, unmasked.
#[derive(Default)]
struct WireParser {
    head_done: bool,
    buffer: Vec<u8>,
}

impl WireParser {
    fn push(&mut self, bytes: &[u8]) -> Vec<Wire> {
        self.buffer.extend_from_slice(bytes);
        let mut seen = Vec::new();
        if !self.head_done {
            let Some(end) = self.buffer.windows(4).position(|w| w == b"\r\n\r\n") else {
                return seen;
            };
            let head: Vec<u8> = self.buffer.drain(..end + 4).collect();
            let line = head.split(|b| *b == b'\r').next().unwrap_or_default();
            seen.push(Wire::Head(String::from_utf8_lossy(line).into_owned()));
            self.head_done = true;
        }
        loop {
            let available = self.buffer.len();
            if available < 2 {
                return seen;
            }
            let (first, second) = (self.buffer[0], self.buffer[1]);
            assert_eq!(first & 0x80, 0x80, "the tap expects unfragmented frames");
            let masked = second & 0x80 != 0;
            let (length, mut offset) = match second & 0x7f {
                126 if available >= 4 => (
                    u16::from_be_bytes([self.buffer[2], self.buffer[3]]) as usize,
                    4,
                ),
                127 if available >= 10 => {
                    let mut wide = [0_u8; 8];
                    wide.copy_from_slice(&self.buffer[2..10]);
                    (
                        usize::try_from(u64::from_be_bytes(wide)).expect("length"),
                        10,
                    )
                }
                126 | 127 => return seen,
                short => (short as usize, 2),
            };
            let mask = if masked {
                if available < offset + 4 {
                    return seen;
                }
                let mut mask = [0_u8; 4];
                mask.copy_from_slice(&self.buffer[offset..offset + 4]);
                offset += 4;
                Some(mask)
            } else {
                None
            };
            if available < offset + length {
                return seen;
            }
            let mut payload: Vec<u8> = self.buffer.drain(..offset + length).skip(offset).collect();
            if let Some(mask) = mask {
                for (index, byte) in payload.iter_mut().enumerate() {
                    *byte ^= mask[index % 4];
                }
            }
            seen.push(match first & 0x0f {
                0x2 => Wire::Binary(payload),
                0x9 => Wire::Ping,
                0xA => Wire::Pong,
                _ => Wire::Other,
            });
        }
    }
}

/// A device connection as the terminator hands it to the relay, reporting
/// every frame the relay reads from it or writes to it.
struct Tapped<S> {
    inner: S,
    connection: usize,
    from_device: WireParser,
    from_relay: WireParser,
    seen: mpsc::UnboundedSender<Seen>,
}

impl<S> Tapped<S> {
    fn new(inner: S, connection: usize, seen: mpsc::UnboundedSender<Seen>) -> Self {
        Self {
            inner,
            connection,
            from_device: WireParser::default(),
            from_relay: WireParser::default(),
            seen,
        }
    }

    fn observe(&mut self, from_device: bool, bytes: &[u8]) {
        let parser = if from_device {
            &mut self.from_device
        } else {
            &mut self.from_relay
        };
        for wire in parser.push(bytes) {
            // The test may have finished; a closed tap is not an error.
            let _ = self.seen.send(Seen {
                connection: self.connection,
                from_device,
                wire,
            });
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Tapped<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) {
            let read = buf.filled()[before..].to_vec();
            this.observe(true, &read);
        }
        poll
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Tapped<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(written)) = poll {
            this.observe(false, &buf[..written]);
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// One frame on the device's data socket.
#[derive(Debug)]
enum DataWire {
    Ping,
    Pong,
    Frame(Frame),
}

/// The data socket's frames in order, read from the terminator's tap.
struct DataSocketLog {
    seen: mpsc::UnboundedReceiver<Seen>,
    connection: Option<usize>,
    /// How many data-socket upgrades the terminator saw.
    attachments: usize,
    /// `(from_device, frame)`.
    log: Vec<(bool, DataWire)>,
    cursor: usize,
}

impl DataSocketLog {
    fn new(seen: mpsc::UnboundedReceiver<Seen>) -> Self {
        Self {
            seen,
            connection: None,
            attachments: 0,
            log: Vec::new(),
            cursor: 0,
        }
    }

    fn record(&mut self, seen: Seen) {
        if let Wire::Head(line) = &seen.wire {
            if seen.from_device && line.contains("/v1/tunnel/data") {
                self.connection = Some(seen.connection);
                self.attachments += 1;
            }
            return;
        }
        if self.connection != Some(seen.connection) {
            return;
        }
        let wire = match seen.wire {
            Wire::Ping => DataWire::Ping,
            Wire::Pong => DataWire::Pong,
            Wire::Binary(bytes) => DataWire::Frame(Frame::decode(&bytes).expect("a tunnel frame")),
            // The key proof's text messages and the closing handshake.
            Wire::Head(_) | Wire::Other => return,
        };
        self.log.push((seen.from_device, wire));
    }

    /// The next frame at or after the cursor that `wanted` accepts, waiting
    /// up to `budget` for it; the cursor moves past it.  Panics with `what`
    /// when none arrives.
    async fn next(
        &mut self,
        what: &str,
        budget: Duration,
        wanted: impl Fn(bool, &DataWire) -> bool,
    ) -> usize {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            while self.cursor < self.log.len() {
                let index = self.cursor;
                self.cursor += 1;
                let (from_device, wire) = &self.log[index];
                if wanted(*from_device, wire) {
                    return index;
                }
            }
            match tokio::time::timeout_at(deadline, self.seen.recv()).await {
                Ok(Some(seen)) => self.record(seen),
                Ok(None) => panic!("{what}: the tap closed\n{}", self.dump()),
                Err(_) => panic!("{what}: not seen within {budget:?}\n{}", self.dump()),
            }
        }
    }

    /// The whole log in order, one frame a line, with the cursor marked:
    /// direction, kind, stream, sequence and acknowledgement.  No payload.
    fn dump(&self) -> String {
        use std::fmt::Write as _;
        let mut out = format!(
            "data socket log: {} frames, cursor {}, attachments {}, connection {:?}\n",
            self.log.len(),
            self.cursor,
            self.attachments,
            self.connection
        );
        for (index, (from_device, wire)) in self.log.iter().enumerate() {
            let direction = if *from_device {
                "device->relay"
            } else {
                "relay->device"
            };
            let _ = match wire {
                DataWire::Ping => writeln!(out, "  [{index}] {direction} Ping"),
                DataWire::Pong => writeln!(out, "  [{index}] {direction} Pong"),
                DataWire::Frame(frame) => writeln!(
                    out,
                    "  [{index}] {direction} {:?} stream={:?} sequence={} ack={} payload_len={}",
                    frame.kind,
                    frame.stream_id,
                    frame.sequence,
                    frame.ack,
                    frame.payload.len()
                ),
            };
            if index + 1 == self.cursor {
                let _ = writeln!(out, "  ---- cursor ----");
            }
        }
        out
    }

    fn frame(&self, index: usize) -> &Frame {
        match &self.log[index].1 {
            DataWire::Frame(frame) => frame,
            other => panic!("expected a tunnel frame, got {other:?}"),
        }
    }
}

fn key_proof() -> ConnectionConfig {
    ConnectionConfig {
        device_auth: DeviceAuth::KeyProof,
        proxy: None,
    }
}

fn expected_echo(body: &[u8]) -> Vec<u8> {
    let mut expected = CANARY.as_bytes().to_vec();
    expected.extend_from_slice(body);
    expected
}

#[tokio::test]
async fn the_client_reaches_ready_by_key_proof_and_serves_an_echo() {
    let deployment = deploy(&["localhost"]).await;
    let mut handle = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("connect in time")
    .expect("the key-proof profile connects through a TLS terminator");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    // Ready means both sockets attached: the echo crosses the data socket,
    // which was admitted by a second proof bound to its attachment ticket.
    let (status, body) = deployment.echo(b"through the terminator").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, expected_echo(b"through the terminator"));

    handle.shutdown().await.expect("client shutdown");
    deployment.running.shutdown().await.expect("relay shutdown");
}

/// Task row E1-13: a keepalive Ping and its Pong on the data socket, between
/// two records of one open stream, do not disturb that stream's sequencing.
///
/// The real client holds the data socket; the terminator's tap names every
/// frame the relay reads from it and writes to it, in order.  One consumer
/// echo stream carries a record before the relay's keepalive Ping and one
/// after the device's Pong, then ends.
#[tokio::test]
async fn a_keepalive_pong_between_stream_records_does_not_disturb_sequencing() {
    const INTERVAL: Duration = tunnel_protocol::DEVICE_CONTROL_PING_INTERVAL;
    let (tap, seen) = mpsc::unbounded_channel();
    let mut log = DataSocketLog::new(seen);
    let deployment = deploy_tapped(&["localhost"], Some(tap)).await;
    let mut handle = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("connect in time")
    .expect("the key-proof profile connects through a TLS terminator");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    let relay_data = |from_device: bool, wire: &DataWire| {
        !from_device && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Data)
    };
    let device_data = |from_device: bool, wire: &DataWire| {
        from_device && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Data)
    };

    let mut stream = deployment.echo_stream().await;
    let before = stream_round_trip(&mut stream, b"before the keepalive").await;
    assert_eq!(before, expected_echo(b"before the keepalive"));
    let relay_first = log
        .next("the first record to the device", BUDGET, relay_data)
        .await;
    let device_first = log
        .next("the first record from the device", BUDGET, device_data)
        .await;

    // The stream stays open and idle until the relay's next keepalive.
    let keepalive = log
        .next(
            "a keepalive Ping on the data socket after the first record",
            INTERVAL + Duration::from_secs(5),
            |from_device, wire| !from_device && matches!(wire, DataWire::Ping),
        )
        .await;
    log.next(
        "the device's Pong to the keepalive",
        BUDGET,
        |from_device, wire| from_device && matches!(wire, DataWire::Pong),
    )
    .await;

    let after = stream_round_trip(&mut stream, b"after the keepalive").await;
    assert_eq!(after, expected_echo(b"after the keepalive"));
    let relay_second = log
        .next("the second record to the device", BUDGET, relay_data)
        .await;
    let device_second = log
        .next("the second record from the device", BUDGET, device_data)
        .await;

    // Task row E1-28: the device answers a keepalive Ping with exactly one
    // Pong.  The WebSocket layer answers a Ping by itself, before it reads
    // the next frame; a second Pong sent by the client on top of that one
    // reached the relay too.  The device reads a Ping that precedes the
    // relay's second record before it reads that record, so every Pong owed
    // by then is on the wire before the device's own second record.  A Ping
    // that lands between those two records may or may not be answered yet,
    // so the count is held between the two.
    let count = |from: usize, to: usize, device: bool, pong: bool| {
        log.log[from..to]
            .iter()
            .filter(|(from_device, wire)| {
                *from_device == device
                    && match wire {
                        DataWire::Ping => !pong,
                        DataWire::Pong => pong,
                        DataWire::Frame(_) => false,
                    }
            })
            .count()
    };
    let pongs = count(keepalive, device_second, true, true);
    let pings_owed = count(keepalive, relay_second, false, false);
    let pings_seen = count(keepalive, device_second, false, false);
    assert!(pings_owed >= 1, "the keepalive is in the window");
    assert!(
        (pings_owed..=pings_seen).contains(&pongs),
        "one Pong for each keepalive Ping: {pongs} Pong(s) for {pings_owed} Ping(s) \
         ({pings_seen} by the device's second record)\n{}",
        log.dump()
    );

    // The consumer ends the stream; it completes with a FIN each way and the
    // relay's closing handshake.
    stream.close(None).await.expect("close the stream");
    let closed = timeout(BUDGET, async {
        loop {
            match stream.next().await {
                Some(Ok(Message::Close(_))) | None => return true,
                Some(Ok(_)) => {}
                Some(Err(_)) => return false,
            }
        }
    })
    .await
    .expect("the stream closes in time");
    assert!(closed, "the consumer stream must end with a clean close");
    let relay_fin = log
        .next("the relay's FIN", BUDGET, |from_device, wire| {
            !from_device && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Fin)
        })
        .await;
    // The device's FIN can precede the relay's on the wire only if it
    // answered before being asked; search from the relay's FIN.
    let device_fin = log
        .next("the device's FIN", BUDGET, |from_device, wire| {
            from_device && matches!(wire, DataWire::Frame(frame) if frame.kind == FrameKind::Fin)
        })
        .await;

    // Each direction numbers its records without a gap or a repeat across
    // the keepalive, and each acknowledges exactly what it had received.
    let (relay_first, device_first) = (log.frame(relay_first), log.frame(device_first));
    let (relay_second, device_second) = (log.frame(relay_second), log.frame(device_second));
    let (relay_fin, device_fin) = (log.frame(relay_fin), log.frame(device_fin));
    let stream_id = relay_first.stream_id;
    for frame in [
        device_first,
        relay_second,
        device_second,
        relay_fin,
        device_fin,
    ] {
        assert_eq!(frame.stream_id, stream_id, "one stream throughout");
    }
    assert_eq!(
        (relay_first.sequence, device_first.sequence),
        (1, 1),
        "the first record each way"
    );
    assert_eq!(device_first.ack, 1, "the device had the first record");
    assert_eq!(
        (relay_second.sequence, relay_second.ack),
        (2, 1),
        "the relay's record after the Pong"
    );
    assert_eq!(
        (device_second.sequence, device_second.ack),
        (2, 2),
        "the device's record after the Pong"
    );
    assert_eq!(
        (relay_fin.sequence, relay_fin.ack),
        (3, 2),
        "the relay's FIN"
    );
    assert_eq!(
        (device_fin.sequence, device_fin.ack),
        (3, 3),
        "the device's FIN"
    );
    // Nothing sequenced was sent twice or out of order anywhere on the
    // socket, and the session never re-attached its data socket.
    for from_device in [false, true] {
        let sequenced: Vec<u64> = log
            .log
            .iter()
            .filter_map(|(direction, wire)| match wire {
                DataWire::Frame(frame)
                    if *direction == from_device
                        && matches!(frame.kind, FrameKind::Data | FrameKind::Fin) =>
                {
                    Some(frame.sequence)
                }
                _ => None,
            })
            .collect();
        assert_eq!(sequenced, [1, 2, 3], "from_device={from_device}");
    }
    assert_eq!(log.attachments, 1, "one data socket for the whole stream");

    handle.shutdown().await.expect("client shutdown");
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[tokio::test]
async fn the_mtls_profile_cannot_attach_through_a_tls_terminator() {
    let deployment = deploy(&["localhost"]).await;
    // The same credentials, offered as a client certificate the terminator
    // does not ask for and cannot forward.
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(
            deployment.client(ConnectionConfig::default()),
        )),
    )
    .await
    .expect("refused in time")
    .expect_err("no TLS identity reaches the relay, so the mTLS profile is refused");
    assert!(
        !matches!(error, ClientError::Cancelled),
        "unexpected {error:?}"
    );
    let (status, _) = deployment.echo(b"nobody home").await;
    assert_ne!(status, StatusCode::OK, "no device may have attached");
}

#[tokio::test]
async fn a_proof_for_a_host_the_relay_is_not_configured_for_is_terminal() {
    // The relay answers to another name; the device dials `localhost` and
    // binds its proof to that.
    let deployment = deploy(&["relay.example.test"]).await;
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("refused in time")
    .expect_err("a wrong-host proof is refused");
    assert!(
        matches!(
            error,
            ClientError::Credential(CredentialError::RelayRefusedKeyProof)
        ),
        "unexpected {error:?}"
    );
    assert!(!error.retryable(), "a refused proof must not be retried");
    assert_eq!(error.code(), "CREDENTIAL_ERROR");
}

#[tokio::test]
async fn a_revoked_device_is_refused_on_its_next_proof() {
    let deployment = deploy(&["localhost"]).await;
    let device = deployment.device();
    deployment
        .catalog
        .revoke_device(device.tenant_id, device.id, chrono::Utc::now())
        .await
        .expect("revoke device");
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(key_proof()))),
    )
    .await
    .expect("refused in time")
    .expect_err("a revoked device does not attach");
    // The key still signs and the certificate still chains, so the proof is
    // accepted; the catalog then refuses the device, typed and terminal.
    assert!(
        matches!(
            error,
            ClientError::Credential(CredentialError::RelayRefusedIdentity)
        ),
        "unexpected {error:?}"
    );
    assert!(!error.retryable());
}

/// A minimal HTTP proxy: answers one `CONNECT` per connection with `status`
/// and, for a 200, pipes bytes both ways.  Reports each `CONNECT` target.
async fn proxy(status: u16) -> (SocketAddr, mpsc::UnboundedReceiver<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
    let address = listener.local_addr().expect("proxy address");
    let (targets, seen) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            let targets = targets.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    match client.read_u8().await {
                        Ok(byte) => head.push(byte),
                        Err(_) => return,
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let mut request_line = head.lines().next().unwrap_or_default().split(' ');
                let (Some("CONNECT"), Some(target)) = (request_line.next(), request_line.next())
                else {
                    return;
                };
                let _ = targets.send(target.to_owned());
                if status != 200 {
                    let _ = client
                        .write_all(format!("HTTP/1.1 {status} Refused\r\n\r\n").as_bytes())
                        .await;
                    return;
                }
                let Ok(mut upstream) = TcpStream::connect(target).await else {
                    return;
                };
                if client
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            });
        }
    });
    (address, seen)
}

#[tokio::test]
async fn the_client_dials_through_a_connect_proxy_when_one_is_configured() {
    let deployment = deploy(&["localhost"]).await;
    let (proxy_address, mut seen) = proxy(200).await;
    let mut handle = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(ConnectionConfig {
            device_auth: DeviceAuth::KeyProof,
            proxy: Some(format!("http://{proxy_address}")),
        }))),
    )
    .await
    .expect("connect in time")
    .expect("connect through the proxy");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");

    // Both device sockets went through the proxy, each as a CONNECT naming
    // the relay's host and port and nothing else.
    let relay_authority = format!("localhost:{}", deployment.terminator.port());
    for socket in ["control", "data"] {
        let target = timeout(BUDGET, seen.recv())
            .await
            .expect("the proxy saw a CONNECT")
            .expect("proxy alive");
        assert_eq!(target, relay_authority, "{socket} socket");
    }
    let (status, body) = deployment.echo(b"through the proxy").await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(body, expected_echo(b"through the proxy"));
    handle.shutdown().await.expect("client shutdown");
}

#[tokio::test]
async fn a_proxy_that_refuses_connect_is_a_retryable_transport_error() {
    let deployment = deploy(&["localhost"]).await;
    let (proxy_address, mut seen) = proxy(403).await;
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(ConnectionConfig {
            device_auth: DeviceAuth::KeyProof,
            proxy: Some(format!("http://{proxy_address}")),
        }))),
    )
    .await
    .expect("refused in time")
    .expect_err("the proxy refused");
    assert!(
        matches!(
            error,
            ClientError::Transport {
                scope: "proxy connect",
                ..
            }
        ),
        "unexpected {error:?}"
    );
    assert!(error.retryable());
    assert!(seen.recv().await.is_some(), "the proxy was asked");
    // Nothing was dialled directly behind the proxy's back.
    let (status, _) = deployment.echo(b"nobody home").await;
    assert_ne!(status, StatusCode::OK);
}

/// A proxy that demands authentication can never be satisfied: this client
/// sends no proxy credentials.  Retrying would only hammer the proxy, so the
/// answer is a terminal configuration error with a fixed message.
#[tokio::test]
async fn a_proxy_that_requires_authentication_is_a_terminal_configuration_error() {
    let deployment = deploy(&["localhost"]).await;
    let (proxy_address, mut seen) = proxy(407).await;
    let error = timeout(
        BUDGET,
        tunnel_client::connect(ConnectOptions::new(deployment.client(ConnectionConfig {
            device_auth: DeviceAuth::KeyProof,
            proxy: Some(format!("http://{proxy_address}")),
        }))),
    )
    .await
    .expect("refused in time")
    .expect_err("the proxy demanded authentication");
    assert!(
        matches!(error, ClientError::Config(_)),
        "unexpected {error:?}"
    );
    assert!(!error.retryable(), "a 407 must not be retried");
    assert_eq!(error.code(), "INVALID_CONFIG");
    assert_eq!(
        error.to_string(),
        "connection.proxy requires proxy authentication (HTTP 407), which this client does not support"
    );
    assert!(seen.recv().await.is_some(), "the proxy was asked");
}

/// A TLS endpoint that answers every ClientHello with a fatal
/// `protocol_version` alert: what a load balancer limited to TLS 1.2 sends
/// a client that offers only TLS 1.3.
async fn tls_1_2_only_terminator() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((mut client, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hello = [0u8; 4096];
                if client.read(&mut hello).await.is_err() {
                    return;
                }
                // Alert record, TLS 1.2 record version, fatal(2),
                // protocol_version(70).
                let _ = client
                    .write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x46])
                    .await;
                let _ = client.shutdown().await;
            });
        }
    });
    address
}

/// The key-proof profile is TLS 1.3 only.  A terminator without TLS 1.3 is
/// reported with a fixed reason under its own code, and is **retryable**
/// (second E1 review): what answered may be a proxy or a portal in the path
/// rather than the relay's terminator, and a terminator's TLS policy is
/// changed without touching the device, so it must not end an unattended
/// client.  It was a terminal `PROTOCOL_ERROR` before that review; a
/// supervisor now retries it at its maximum delay (`e1_client_addon`), and
/// `tunnel-client connect` keeps the terminal classification it published.
/// The mTLS profile's classification of the same alert is unchanged.
#[tokio::test]
async fn a_terminator_without_tls_1_3_is_named_and_retryable_under_key_proof_only() {
    let deployment = deploy(&["localhost"]).await;
    let terminator = tls_1_2_only_terminator().await;
    let attempt = |device_auth| {
        let mut config = deployment.client(ConnectionConfig {
            device_auth,
            proxy: None,
        });
        config.relay_url = format!(
            "wss://localhost:{}{PREFIX}/v1/tunnel/control",
            terminator.port()
        );
        async move {
            timeout(BUDGET, tunnel_client::connect(ConnectOptions::new(config)))
                .await
                .expect("refused in time")
                .expect_err("no TLS version in common")
        }
    };

    let error = attempt(DeviceAuth::KeyProof).await;
    assert!(
        matches!(error, ClientError::TlsVersionUnsupported),
        "unexpected {error:?}"
    );
    assert!(
        error.retryable(),
        "a TLS version mismatch must not end an unattended device"
    );
    assert_eq!(error.code(), "TLS_VERSION_UNSUPPORTED");
    assert_eq!(
        error.to_string(),
        "the relay's TLS endpoint does not support TLS 1.3, which the key-proof profile requires"
    );
    // The CLI's published classification of it is unchanged; an unattended
    // host retries it under its own code.
    let cause = tunnel_client::supervisor::Cause::from_client(&error);
    assert_eq!(cause.code(), "TLS_VERSION_UNSUPPORTED");

    let error = attempt(DeviceAuth::Mtls).await;
    assert!(
        matches!(
            error,
            ClientError::Transport {
                scope: "websocket handshake",
                ..
            }
        ),
        "the mTLS profile's classification changed: {error:?}"
    );
    assert!(error.retryable());
}

/// A TCP path to `upstream` that can be frozen: from then on nothing is
/// forwarded in either direction and no connection is closed -- what a
/// laptop that slept, a NAT that forgot the flow or a changed network
/// leaves behind.  New connections are accepted and held, answering nothing.
async fn freezable_path(upstream: SocketAddr) -> (SocketAddr, tokio::sync::watch::Sender<bool>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let (freeze, frozen) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while let Ok((mut device, _)) = listener.accept().await {
            let mut frozen = frozen.clone();
            tokio::spawn(async move {
                if *frozen.borrow() {
                    // Held open and silent for the rest of the test.
                    std::future::pending::<()>().await;
                }
                let Ok(mut relay) = TcpStream::connect(upstream).await else {
                    return;
                };
                let (mut from_device, mut to_device) = device.split();
                let (mut from_relay, mut to_relay) = relay.split();
                let freeze = async {
                    loop {
                        if *frozen.borrow() {
                            return;
                        }
                        if frozen.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                };
                tokio::select! {
                    _ = tokio::io::copy(&mut from_device, &mut to_relay) => {}
                    _ = tokio::io::copy(&mut from_relay, &mut to_device) => {}
                    () = freeze => {
                        // Both sockets stay open; nothing more crosses.
                        std::future::pending::<()>().await;
                    }
                }
            });
        }
    });
    (address, freeze)
}

/// Second E1 review, item 7: a session whose path went dead without a close
/// -- the relay's keepalive Pings stop arriving, and nothing else does -- is
/// ended by the client's own receive deadline (2.5 keepalive intervals), so
/// a supervisor reconnects.  Before it the client read both sockets with no
/// deadline and stayed "ready" on a dead path until something tried to
/// write and the kernel gave up, which for an idle device is never.
#[tokio::test]
async fn a_path_that_goes_silent_ends_the_session_by_the_receive_deadline() {
    const INTERVAL: Duration = tunnel_protocol::DEVICE_CONTROL_PING_INTERVAL;
    let deployment = deploy(&["localhost"]).await;
    let (path, freeze) = freezable_path(deployment.terminator).await;
    let mut config = deployment.client(key_proof());
    config.relay_url = format!("wss://localhost:{}{PREFIX}/v1/tunnel/control", path.port());
    let mut handle = timeout(BUDGET, tunnel_client::connect(ConnectOptions::new(config)))
        .await
        .expect("connect in time")
        .expect("connected through the path");
    timeout(BUDGET, handle.wait_ready())
        .await
        .expect("ready in time")
        .expect("ready");
    let (status, _) = deployment.echo(b"before the freeze").await;
    assert_eq!(status, StatusCode::OK);

    // Past the relay's first keepalive on both sockets, which is what arms
    // the deadline: a relay that sends none is never timed out.
    tokio::time::sleep(INTERVAL + Duration::from_secs(2)).await;
    assert!(
        matches!(
            *handle.readiness().borrow(),
            tunnel_client::Readiness::Ready(_)
        ),
        "an idle session with keepalives stays ready"
    );
    assert_eq!(handle.status_snapshot().socket_receive_timeouts, 0);

    freeze.send_replace(true);
    let frozen_at = tokio::time::Instant::now();
    let mut readiness = handle.readiness();
    let closed = timeout(
        INTERVAL * 4,
        readiness.wait_for(|state| matches!(state, tunnel_client::Readiness::Closed { .. })),
    )
    .await
    .expect("the session ended within four keepalive intervals of the path going silent")
    .expect("readiness channel")
    .clone();
    let noticed = frozen_at.elapsed();
    let tunnel_client::Readiness::Closed { reason } = closed else {
        unreachable!("waited for Closed");
    };
    // Not before two keepalives were missed, and not after the bound: the
    // last frame arrived at most one interval before the freeze.
    assert!(
        noticed >= INTERVAL * 3 / 2 && noticed <= INTERVAL * 5 / 2 + Duration::from_secs(3),
        "noticed after {noticed:?}: {reason}"
    );
    assert!(reason.contains("no frame"), "{reason}");
    assert!(
        handle.status_snapshot().socket_receive_timeouts >= 1,
        "the timeout is counted apart from other closes"
    );
    let error = handle.stop().await.expect_err("the session failed");
    assert!(
        matches!(
            error,
            ClientError::Transport {
                scope: tunnel_client::DEVICE_SOCKET_SILENT_SCOPE,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.retryable());
    assert_eq!(error.code(), "TRANSPORT_ERROR");
    deployment.running.shutdown().await.expect("relay shutdown");
}

#[test]
fn in_memory_credentials_are_checked_when_pinned() {
    let pki = FixturePki::new().expect("PKI");
    let topology = FixtureTopology::new(&pki).expect("topology");
    let device = &topology.devices_a[0];
    let other = &topology.devices_a[1];
    let ca = pki.server_ca.certificate_pem.as_bytes();
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            ca,
        )
        .is_ok()
    );
    // Another device's key is not this certificate's.
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            other.certificate.private_key_pem.as_bytes(),
            ca,
        )
        .is_err()
    );
    assert!(PinnedCredentials::from_pem(b"", b"", ca).is_err());
    assert!(
        PinnedCredentials::from_pem(
            device.certificate.certificate_pem.as_bytes(),
            device.certificate.private_key_pem.as_bytes(),
            b"not a bundle",
        )
        .is_err()
    );
    // The key never appears in debug output.
    let pinned = PinnedCredentials::from_pem(
        device.certificate.certificate_pem.as_bytes(),
        device.certificate.private_key_pem.as_bytes(),
        ca,
    )
    .expect("pinned");
    assert!(format!("{pinned:?}").contains("<redacted>"));
    // Handing the key's buffer over pins the same credentials, and applies
    // the same checks.
    let owning = PinnedCredentials::from_pem_owning_key(
        device.certificate.certificate_pem.as_bytes(),
        device.certificate.private_key_pem.clone().into_bytes(),
        ca,
    )
    .expect("pinned from an owned key buffer");
    assert_eq!(owning, pinned);
    assert!(
        PinnedCredentials::from_pem_owning_key(
            device.certificate.certificate_pem.as_bytes(),
            other.certificate.private_key_pem.clone().into_bytes(),
            ca,
        )
        .is_err()
    );
}
