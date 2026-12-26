//! HTTP CONNECT through `http-proxy-v1` (docs/connect.md): who may open what,
//! in each form a caller can ask in.

use std::{collections::BTreeSet, io::ErrorKind, net::SocketAddr, time::Duration};

use futures_util::{SinkExt, StreamExt};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::{Instant, sleep, timeout},
};
use tokio_rustls::client::TlsStream;
use tokio_tungstenite::tungstenite::{Message, client::IntoClientRequest};
use tunnel_catalog::{Catalog, GrantSpec, PermissionSet, ServiceSpec};
use tunnel_connector::{Capsules, Piece, datagram};
use tunnel_exit_node::{HttpProxyConfig, LimitsConfig};
use tunnel_http_forward::proxy::{EXIT_NODE_GROUP_ID, EXIT_NODE_ID, Options, SERVICE_ID};
use uuid::Uuid;

use super::{
    IO_TIMEOUT, PROXY_PROFILE, SCENARIO_TIMEOUT, STARTUP_TIMEOUT, connect_consumer_tls,
    connect_proxies,
};
use crate::{HarnessError, OidcTokenOptions, Result, RunningHarness};

const HTTP: &str = "http:invoke";
const CONNECT: &str = "http:connect";
/// An open connection asks every ten seconds whether it may go on.
const ENDS_WITHIN: Duration = Duration::from_secs(20);

/// Connect a device at `device_addr` and open connections through it at each
/// of `consumer_addrs`.
pub(crate) async fn exercise(
    harness: &RunningHarness,
    device_addr: SocketAddr,
    consumer_addrs: &[SocketAddr],
) -> Result<()> {
    let listener = bind_tcp().await?;
    let closed = bind_tcp().await?;
    let echo = listener.local_addr().map_err(HarnessError::Io)?.port();
    let other = closed.local_addr().map_err(HarnessError::Io)?.port();
    let udp = UdpSocket::bind(("127.0.0.1", 0))
        .await
        .map_err(HarnessError::Io)?;
    let datagrams = udp.local_addr().map_err(HarnessError::Io)?.port();
    let mut targets = JoinSet::new();
    targets.spawn(echo_connections(listener));
    targets.spawn(echo_datagrams(udp));
    let listener = bind_tcp().await?;
    let recorder = listener.local_addr().map_err(HarnessError::Io)?.port();
    let (told, mut ended) = mpsc::unbounded_channel();
    targets.spawn(record_ends(listener, told));

    let group = Uuid::new_v4();
    let connects = Options {
        connect: true,
        ..Options::default()
    };
    // One service that opens connections, one that could but whose caller may
    // only send requests, and one that takes requests alone.
    let opens = add_service(harness, Some(&connects), Some(group), CONNECT).await?;
    let requests = add_service(harness, Some(&connects), None, HTTP).await?;
    let plain = add_service(harness, None, None, HTTP).await?;
    let proxy = |options: &Options| HttpProxyConfig {
        connect_allow: if options.connect {
            vec![
                format!("tcp:{echo}"),
                format!("tcp:{recorder}"),
                format!("udp:{datagrams}"),
            ]
        } else {
            Vec::new()
        },
        // Nobody answers there, which is an answer too.
        upstream: "http://127.0.0.1:9".to_owned(),
        options: options.clone(),
        ..HttpProxyConfig::default()
    };
    let only_connects = HttpProxyConfig {
        upstream: String::new(),
        ..proxy(&connects)
    };
    let proxies = vec![
        (opens, only_connects),
        (requests, proxy(&connects)),
        (plain, proxy(&Options::default())),
    ];
    let device = &harness.topology.devices_a[0];
    let connected = connect_proxies(
        harness,
        device,
        proxies,
        device_addr,
        LimitsConfig::default(),
    )
    .await?;
    let result = async {
        let mut open = Vec::new();
        for address in consumer_addrs {
            let caller = Caller {
                harness,
                address: *address,
                selector: (EXIT_NODE_ID, device.id),
            };
            let target = format!("localhost:{echo}");
            caller.wait_for_route(opens, &target).await?;
            caller.uses_each_form(opens, echo, datagrams).await?;
            Caller {
                selector: (EXIT_NODE_GROUP_ID, group),
                ..caller
            }
            .opens(opens, &target)
            .await?;

            caller.breaks_off(opens, recorder, &mut ended).await?;

            // The device's owner did not allow it.
            caller
                .is_refused(opens, &format!("localhost:{other}"), CONNECT, 403)
                .await?;
            caller
                .is_refused(opens, &format!("10.0.0.1:{echo}"), CONNECT, 403)
                .await?;
            // Nor does it do without the grant, the token's scope or a token.
            caller.is_refused(requests, &target, BOTH, 403).await?;
            caller.is_refused(plain, &target, BOTH, 403).await?;
            caller.is_refused(opens, &target, HTTP, 403).await?;
            caller.is_refused(opens, &target, "", 407).await?;
            // And whoever may connect sends no requests.
            caller.sends_no_request(opens).await?;
            open.push(caller.opens(opens, &target).await?);
        }
        set_grant(harness, opens, CONNECT, false).await?;
        for mut stream in open {
            ends(&mut stream).await?;
        }
        Ok(())
    }
    .await;
    let stopped = connected.shutdown().await;
    result.and(stopped)
}

static UPLOAD: [u8; 100_000] = [1; 100_000];
const BOTH: &str = "http:invoke http:connect";

async fn bind_tcp() -> Result<TcpListener> {
    TcpListener::bind(("127.0.0.1", 0))
        .await
        .map_err(HarnessError::Io)
}

async fn add_service(
    harness: &RunningHarness,
    options: Option<&Options>,
    group: Option<Uuid>,
    operation: &str,
) -> Result<Uuid> {
    let device = &harness.topology.devices_a[0];
    let service_id = Uuid::new_v4();
    let mut capabilities = serde_json::json!({
        "operations": [operation],
        "http_forward_profile": PROXY_PROFILE,
    });
    if let Some(options) = options {
        capabilities["proxy_options"] = serde_json::to_value(options)
            .map_err(|error| HarnessError::InvalidInput(error.to_string()))?;
    }
    if let Some(group) = group {
        capabilities["exit_node_group_id"] = group.to_string().into();
    }
    harness
        .production_catalog()?
        .add_service(&ServiceSpec {
            tenant_id: device.tenant_id,
            device_id: device.id,
            service_id,
            service_type: "http-forward".to_owned(),
            display_name: "Synthetic connections".to_owned(),
            capabilities,
            version: 1,
            active: true,
        })
        .await
        .map_err(|error| HarnessError::Redis(format!("adding a service: {error}")))?;
    set_grant(harness, service_id, operation, true).await?;
    Ok(service_id)
}

async fn set_grant(
    harness: &RunningHarness,
    service_id: Uuid,
    operation: &str,
    active: bool,
) -> Result<()> {
    let device = &harness.topology.devices_a[0];
    harness
        .production_catalog()?
        .upsert_grant(&GrantSpec {
            tenant_id: device.tenant_id,
            principal_id: harness.topology.consumers_a[0].id,
            device_id: device.id,
            service_id,
            permissions: PermissionSet {
                operations: BTreeSet::from([operation.to_owned()]),
            },
            constraints: serde_json::json!({}),
            expires_at: None,
            active,
        })
        .await
        .map(drop)
        .map_err(|error| HarnessError::Redis(format!("changing a grant: {error}")))
}

type Stream = TlsStream<TcpStream>;

#[derive(Clone, Copy)]
struct Caller<'a> {
    harness: &'a RunningHarness,
    address: SocketAddr,
    selector: (&'static str, Uuid),
}

impl Caller<'_> {
    fn token(&self, scope: &str) -> Result<String> {
        self.harness.oidc.issue_with(
            &self.harness.topology.consumers_a[0].name,
            OidcTokenOptions {
                expires_in: SCENARIO_TIMEOUT,
                scope: Some(format!("echo:invoke {scope}")),
                ..OidcTokenOptions::default()
            },
        )
    }

    async fn dial(&self) -> Result<Stream> {
        let ca = &self.harness.pki.server_ca.certificate_der;
        connect_consumer_tls(self.address, ca).await
    }

    /// Send a head and return the one that comes back.
    async fn head(&self, service_id: Uuid, request: &str) -> Result<(Stream, String)> {
        let mut stream = self.dial().await?;
        let (name, id) = self.selector;
        let head = format!("{request}{name}: {id}\r\n{SERVICE_ID}: {service_id}\r\n\r\n");
        stream
            .write_all(head.as_bytes())
            .await
            .map_err(HarnessError::Io)?;
        let mut answer = Vec::new();
        while !answer.ends_with(b"\r\n\r\n") {
            let byte = timeout(IO_TIMEOUT, stream.read_u8())
                .await
                .map_err(|_| HarnessError::Timeout("the answer to a CONNECT".into()))?;
            answer.push(byte.map_err(HarnessError::Io)?);
        }
        Ok((
            stream,
            String::from_utf8_lossy(&answer).to_ascii_lowercase(),
        ))
    }

    async fn connect(
        &self,
        service_id: Uuid,
        target: &str,
        scope: &str,
    ) -> Result<(Stream, String)> {
        let credential = if scope.is_empty() {
            String::new()
        } else {
            format!("proxy-authorization: Bearer {}\r\n", self.token(scope)?)
        };
        let request = format!("CONNECT {target} HTTP/1.1\r\nhost: {target}\r\n{credential}");
        self.head(service_id, &request).await
    }

    async fn wait_for_route(&self, service_id: Uuid, target: &str) -> Result<()> {
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            let (_, head) = self.connect(service_id, target, CONNECT).await?;
            if head.starts_with("http/1.1 200 ") {
                return Ok(());
            }
            if Instant::now() >= deadline {
                return Err(HarnessError::Timeout(format!(
                    "no route to connect: {head}"
                )));
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    async fn opens(&self, service_id: Uuid, target: &str) -> Result<Stream> {
        let (mut stream, head) = self.connect(service_id, target, CONNECT).await?;
        expect(head.starts_with("http/1.1 200 "), &head)?;
        expect(
            !head.contains("transfer-encoding") && !head.contains("content-length"),
            "the answer to a CONNECT says that it has a body",
        )?;
        echoes(&mut stream, b"hello").await?;
        Ok(stream)
    }

    async fn uses_each_form(&self, service_id: Uuid, tcp: u16, udp: u16) -> Result<()> {
        // A caller that is done sending still gets its answer, whole.
        let mut stream = self.opens(service_id, &format!("127.0.0.1:{tcp}")).await?;
        let sent = vec![0x5a; 300 * 1024];
        let (mut reader, mut writer) = tokio::io::split(&mut stream);
        let mut received = Vec::new();
        let both = async {
            tokio::try_join!(
                async {
                    writer.write_all(&sent).await?;
                    writer.shutdown().await
                },
                reader.read_to_end(&mut received)
            )
        };
        timeout(IO_TIMEOUT, both)
            .await
            .map_err(|_| HarnessError::Timeout("the rest of a connection".into()))?
            .map_err(HarnessError::Io)?;
        expect(received == sent, "a connection lost bytes at its end")?;

        // RFC 9298.
        let token = self.token(CONNECT)?;
        let request = format!(
            "GET /.well-known/masque/udp/127.0.0.1/{udp}/ HTTP/1.1\r\nhost: localhost\r\n\
             connection: upgrade\r\nupgrade: connect-udp\r\ncapsule-protocol: ?1\r\n\
             authorization: Bearer {token}\r\n"
        );
        let (mut stream, head) = self.head(service_id, &request).await?;
        expect(head.starts_with("http/1.1 101 "), &head)?;
        stream
            .write_all(&datagram(b"ping"))
            .await
            .map_err(HarnessError::Io)?;
        let mut capsules = Capsules::default();
        let mut buffer = [0; 1024];
        let answer = loop {
            let piece = capsules
                .piece()
                .map_err(|error| HarnessError::Http(error.to_string()))?;
            match piece {
                Some(Piece::Datagram(payload)) => break payload,
                Some(_) => continue,
                None => {}
            }
            let read = timeout(IO_TIMEOUT, stream.read(&mut buffer))
                .await
                .map_err(|_| HarnessError::Timeout("a datagram".into()))?
                .map_err(HarnessError::Io)?;
            expect(read > 0, "the way for datagrams closed")?;
            capsules.push(&buffer[..read]);
        };
        expect(answer[..] == *b"ping", "a datagram came back changed")?;

        self.uses_a_websocket(service_id, tcp).await
    }

    /// A target can tell half of an upload from a whole one.
    async fn breaks_off(
        &self,
        service_id: Uuid,
        recorder: u16,
        ended: &mut mpsc::UnboundedReceiver<std::io::Result<usize>>,
    ) -> Result<()> {
        let target = format!("localhost:{recorder}");
        let mut end = async || {
            timeout(IO_TIMEOUT, ended.recv())
                .await
                .map_err(|_| HarnessError::Timeout("the end of an upload".into()))?
                .ok_or_else(|| HarnessError::Http("nobody records".into()))
        };
        for _ in 0..3 {
            let (mut stream, head) = self.connect(service_id, &target, CONNECT).await?;
            expect(head.starts_with("http/1.1 200 "), &head)?;
            stream.write_all(&UPLOAD).await.map_err(HarnessError::Io)?;
            stream.flush().await.map_err(HarnessError::Io)?;
            sleep(Duration::from_millis(200)).await;
            // With no TLS end, as when a program is killed.
            drop(stream);
            let end = end().await?;
            expect(
                matches!(&end, Err(error) if error.kind() == ErrorKind::ConnectionReset),
                &format!("a target took a part of an upload for the whole: {end:?}"),
            )?;
        }
        let (mut stream, head) = self.connect(service_id, &target, CONNECT).await?;
        expect(head.starts_with("http/1.1 200 "), &head)?;
        stream.write_all(&UPLOAD).await.map_err(HarnessError::Io)?;
        stream.shutdown().await.map_err(HarnessError::Io)?;
        let end = end().await?;
        expect(
            matches!(end, Ok(length) if length == UPLOAD.len()),
            &format!("a whole upload ended with {end:?}"),
        )
    }

    async fn uses_a_websocket(&self, service_id: Uuid, port: u16) -> Result<()> {
        let http = |error: &dyn std::fmt::Display| HarnessError::Http(error.to_string());
        let address = format!("wss://localhost/.well-known/masque/tcp/localhost/{port}/");
        let mut request = address
            .into_client_request()
            .map_err(|error| http(&error))?;
        let (name, id) = self.selector;
        for (name, value) in [
            ("authorization", format!("Bearer {}", self.token(CONNECT)?)),
            ("sec-websocket-protocol", "connect-tcp".to_owned()),
            (name, id.to_string()),
            (SERVICE_ID, service_id.to_string()),
        ] {
            let value = value.parse().map_err(|error| http(&error))?;
            request.headers_mut().insert(name, value);
        }
        let opening = tokio_tungstenite::client_async(request, self.dial().await?);
        let (mut socket, _) = timeout(IO_TIMEOUT, opening)
            .await
            .map_err(|_| HarnessError::Timeout("opening a WebSocket".into()))?
            .map_err(|error| http(&error))?;
        // One capsule of connect-tcp comes back as one, or as some.
        let sent = capsule(b"through a websocket");
        socket
            .send(Message::binary(sent))
            .await
            .map_err(|error| http(&error))?;
        let mut capsules = Capsules::default();
        let mut received = Vec::new();
        while received.len() < b"through a websocket".len() {
            let message = timeout(IO_TIMEOUT, socket.next())
                .await
                .map_err(|_| HarnessError::Timeout("a WebSocket's answer".into()))?
                .ok_or_else(|| http(&"the WebSocket ended early"))?
                .map_err(|error| http(&error))?;
            capsules.push(&message.into_data());
            while let Some(piece) = capsules.piece().map_err(|error| http(&error))? {
                if let Piece::Data(bytes) = piece {
                    received.extend_from_slice(&bytes);
                }
            }
        }
        expect(
            received == b"through a websocket",
            "a WebSocket's bytes came back changed",
        )
    }

    async fn is_refused(
        &self,
        service_id: Uuid,
        target: &str,
        scope: &str,
        status: u16,
    ) -> Result<()> {
        let (_, head) = self.connect(service_id, target, scope).await?;
        expect(
            head.starts_with(&format!("http/1.1 {status} "))
                && head.contains("connection: close")
                && (status != 407 || head.contains("proxy-authenticate: ")),
            &format!("{target} with {scope:?} was not refused as it should be: {head}"),
        )
    }

    async fn sends_no_request(&self, service_id: Uuid) -> Result<()> {
        let token = self.token(BOTH)?;
        let request =
            format!("GET / HTTP/1.1\r\nhost: localhost\r\nauthorization: Bearer {token}\r\n");
        let (_, head) = self.head(service_id, &request).await?;
        expect(
            head.starts_with("http/1.1 403 "),
            &format!("a grant to connect let a request through: {head}"),
        )
    }
}

/// A DATA capsule of connect-tcp, for few bytes.
fn capsule(bytes: &[u8]) -> Vec<u8> {
    let length = u8::try_from(bytes.len()).expect("few bytes");
    assert!(length < 0x40, "a longer one has a longer length");
    [&[0x08, length], bytes].concat()
}

fn expect(holds: bool, problem: &str) -> Result<()> {
    if holds {
        Ok(())
    } else {
        Err(HarnessError::Http(format!("HTTP proxy connect: {problem}")))
    }
}

async fn echoes(stream: &mut Stream, bytes: &[u8]) -> Result<()> {
    let mut received = vec![0; bytes.len()];
    let exchange = async {
        stream.write_all(bytes).await?;
        stream.flush().await?;
        stream.read_exact(&mut received).await
    };
    timeout(IO_TIMEOUT, exchange)
        .await
        .map_err(|_| HarnessError::Timeout("an echo through a connection".into()))?
        .map_err(HarnessError::Io)?;
    expect(received == bytes, "a connection changed its bytes")
}

/// Wait until a connection without access is closed.
async fn ends(stream: &mut Stream) -> Result<()> {
    let mut byte = [0; 1];
    match timeout(ENDS_WITHIN, stream.read(&mut byte)).await {
        Ok(Ok(1..)) => expect(false, "a connection had more to say"),
        Ok(_) => Ok(()),
        Err(_) => expect(false, "a connection outlived its grant"),
    }
}

async fn echo_connections(listener: TcpListener) {
    let mut connections = JoinSet::new();
    while let Ok((stream, _)) = listener.accept().await {
        connections.spawn(async move {
            let (mut reader, mut writer) = stream.into_split();
            let _ = tokio::io::copy(&mut reader, &mut writer).await;
        });
    }
}

/// Read all that comes on each connection and tell how it ended.
async fn record_ends(listener: TcpListener, told: mpsc::UnboundedSender<std::io::Result<usize>>) {
    let mut connections = JoinSet::new();
    while let Ok((mut stream, _)) = listener.accept().await {
        let told = told.clone();
        connections.spawn(async move {
            let _ = told.send(stream.read_to_end(&mut Vec::new()).await);
        });
    }
}

async fn echo_datagrams(socket: UdpSocket) {
    let mut buffer = [0; 2048];
    while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
        let _ = socket.send_to(&buffer[..length], from).await;
    }
}
