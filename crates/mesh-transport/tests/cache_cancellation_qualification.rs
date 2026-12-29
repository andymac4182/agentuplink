//! Cross-crate cache cancellation qualification over authenticated loopback.

use std::{
    error::Error as StdError,
    future::{Future, poll_fn},
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{Arc, atomic::AtomicUsize},
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use mesh_cache::admission::TierBudget;
use mesh_cache_distributed::{
    Store,
    disk::{DiskStore, DiskStoreConfig},
    engine::FailureCertainty,
    read::{ReadLimits, get_from_peers},
    reference::{
        ReferenceConfig, ReferenceCoordinator, ReferenceError, ReferenceMutationError,
        ReferenceStore, VerifiedObject,
    },
    stream::{Verified, Verifier, VerifyError, verify_to_stage},
};
use mesh_coordination::InMemoryBackend;
use mesh_http::BodyBudget;
use mesh_test_support::{
    cancellation::{CancellationEvidence, ResourceKind, ResourceLedger, ResourceSnapshot},
    fault_schedule::{FaultParticipant, FaultSchedule, FaultTrace},
};
use mesh_transport::pool::LinkUsage;
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, duplex},
    sync::{Notify, mpsc, oneshot},
    task::JoinHandle,
    time::{Instant, timeout, timeout_at},
};

#[cfg(feature = "http2")]
use tokio::net::{TcpListener, TcpStream};

#[cfg(feature = "http3")]
use std::net::SocketAddr;

const SERVER_NAME: &str = "peer.example.test";
const CASE_TIMEOUT: Duration = Duration::from_secs(4);
const BARRIER_TIMEOUT: Duration = Duration::from_secs(6);
const REPETITIONS: usize = 3;
const OBJECT_BYTES: usize = 16 * 1024;
const STAGE_PREFIX_BYTES: usize = 4096;
const TRANSFERRED_BYTES: usize = OBJECT_BYTES / 2;
const FLOW_CONTROL_CHUNK_BYTES: usize = 4 * 1024;
const MAX_FLOW_CONTROL_CHUNKS: usize = 64;
const LARGE_REFERENCE_BYTES: usize = 128 * 1024;
const REFERENCE_PREFIX_BYTES: usize = 4 * 1024;
const REFERENCE_KEY: &[u8] = b"joined-large-object";
const REFERENCE_VERSION: &[u8] = b"sha256-v1";
const CANCELLED_REFERENCE_KEY: &[u8] = b"joined-cancelled-object";

type TestResult<T = ()> = Result<T, Box<dyn StdError + Send + Sync>>;
type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type OpenFuture<'a, C> =
    BoxFuture<'a, Result<(<C as Carrier>::ClientSend, <C as Carrier>::ClientRecv), String>>;

struct Pki {
    root: Certificate,
    server: Certificate,
    server_key: KeyPair,
    client: Certificate,
    client_key: KeyPair,
}

impl Pki {
    fn new() -> Self {
        let root_key = KeyPair::generate().expect("test CA key");
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params
            .self_signed(&root_key)
            .expect("test CA certificate");
        let issuer = rcgen::Issuer::from_params(&root_params, root_key);
        let issue = |name: &str, usage| {
            let key = KeyPair::generate().expect("test leaf key");
            let mut params = CertificateParams::new(vec![name.to_owned()]).expect("leaf params");
            params.extended_key_usages = vec![usage];
            let certificate = params
                .signed_by(&key, &issuer)
                .expect("test leaf certificate");
            (certificate, key)
        };
        let (server, server_key) = issue(SERVER_NAME, ExtendedKeyUsagePurpose::ServerAuth);
        let (client, client_key) =
            issue("client.example.test", ExtendedKeyUsagePurpose::ClientAuth);
        Self {
            root,
            server,
            server_key,
            client,
            client_key,
        }
    }

    fn server_config(&self) -> ServerConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.root.der().clone()).expect("client root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone())
                .build()
                .expect("client verifier");
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.server.der().clone()], key_der(&self.server_key))
            .expect("server config")
    }

    fn client_config(&self) -> ClientConfig {
        let mut roots = RootCertStore::empty();
        roots.add(self.root.der().clone()).expect("server root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![self.client.der().clone()], key_der(&self.client_key))
            .expect("client config")
    }
}

fn key_der(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
}

fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER_NAME.to_owned()).expect("server name")
}

trait Carrier: Send + Sync + 'static {
    type Client: Clone + Send + Sync + 'static;
    type Server: Send + 'static;
    type ClientSend: Send + 'static;
    type ClientRecv: Send + 'static;
    type ServerStream: Send + 'static;
    type ServerSend: Send + 'static;
    type ServerRecv: Send + 'static;
    type Fixture: Send + 'static;

    const NAME: &'static str;
    const FLOW_CONTROL_WINDOW_BYTES: usize;
    fn is_cancelled(error: &str) -> bool;
    fn observe_response_reset(
        send: &mut Self::ServerSend,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<(), String>>;

    fn connect<'a>(pki: &'a Pki) -> BoxFuture<'a, Result<Self::Fixture, String>>;
    fn client(fixture: &Self::Fixture) -> Self::Client;
    fn server(fixture: &mut Self::Fixture) -> &mut Self::Server;
    fn shutdown(fixture: Self::Fixture) -> BoxFuture<'static, ()>;

    fn open<'a>(client: &'a Self::Client, path: String, deadline: Instant) -> OpenFuture<'a, Self>;
    fn accept<'a>(
        server: &'a mut Self::Server,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Self::ServerStream, String>>;
    fn split_server(stream: Self::ServerStream) -> (Self::ServerSend, Self::ServerRecv);

    fn finish_request<'a>(
        send: &'a mut Self::ClientSend,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn send_request_chunk<'a>(
        send: &'a mut Self::ClientSend,
        bytes: Bytes,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn receive_request_chunk<'a>(
        recv: &'a mut Self::ServerRecv,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Option<Bytes>, String>>;
    fn cancel_request(send: &mut Self::ClientSend);
    fn receive_response<'a>(
        recv: &'a mut Self::ClientRecv,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<StatusCode, String>>;
    fn receive_chunk<'a>(
        recv: &'a mut Self::ClientRecv,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Option<Bytes>, String>>;
    fn send_response<'a>(
        send: &'a mut Self::ServerSend,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn send_chunk<'a>(
        send: &'a mut Self::ServerSend,
        bytes: Bytes,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>>;
    fn finish_response<'a>(
        send: &'a mut Self::ServerSend,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>>;
}

fn request(path: &str) -> Request<()> {
    Request::get(format!("https://{SERVER_NAME}{path}"))
        .body(())
        .expect("loopback request")
}

#[cfg(feature = "http2")]
fn h2_limits() -> mesh_transport::http2::Limits {
    mesh_transport::http2::Limits {
        max_concurrent_streams: 1,
        max_header_list_bytes: 16 * 1024,
        stream_window_bytes: 16 * 1024,
        connection_window_bytes: 32 * 1024,
        max_send_buffer_bytes: 32 * 1024,
        max_chunk_bytes: 4 * 1024,
        stream_idle_timeout: CASE_TIMEOUT,
    }
}

#[cfg(feature = "http2")]
struct H2Fixture {
    client: Arc<mesh_transport::http2::Client>,
    server: mpsc::Receiver<mesh_transport::http2::PendingRequest>,
    client_driver: JoinHandle<Result<(), h2::Error>>,
    server_driver: JoinHandle<Result<(), String>>,
}

#[cfg(feature = "http2")]
struct Http2;

#[cfg(feature = "http2")]
impl Carrier for Http2 {
    type Client = Arc<mesh_transport::http2::Client>;
    type Server = mpsc::Receiver<mesh_transport::http2::PendingRequest>;
    type ClientSend = mesh_transport::http2::ClientSend;
    type ClientRecv = mesh_transport::http2::ClientRecv;
    type ServerStream = mesh_transport::http2::Http2ServerStream;
    type ServerSend = mesh_transport::http2::ServerSend;
    type ServerRecv = mesh_transport::http2::ServerRecv;
    type Fixture = H2Fixture;

    const NAME: &'static str = "h2";
    const FLOW_CONTROL_WINDOW_BYTES: usize = 16 * 1024;

    fn is_cancelled(error: &str) -> bool {
        error == "HTTP/2 peer cancelled the stream"
    }

    fn observe_response_reset(
        send: &mut Self::ServerSend,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            let reset = timeout_at(deadline, poll_fn(|context| send.poll_reset(context)))
                .await
                .map_err(display_error)?;
            Err(display_error(reset))
        })
    }

    fn connect<'a>(pki: &'a Pki) -> BoxFuture<'a, Result<Self::Fixture, String>> {
        Box::pin(async move {
            use mesh_transport::http2::{ClientTls, ServerTls};
            let limits = h2_limits();
            let listener = TcpListener::bind("127.0.0.1:0")
                .await
                .map_err(display_error)?;
            let address = listener.local_addr().map_err(display_error)?;
            let server_tls = ServerTls::new(Arc::new(pki.server_config()));
            let server_task = tokio::spawn(async move {
                let (socket, _) = listener
                    .accept()
                    .await
                    .map_err(|error| mesh_transport::http2::Error::Transport(error.to_string()))?;
                let (identity, tls) = server_tls
                    .accept(socket, Instant::now() + CASE_TIMEOUT)
                    .await?;
                mesh_transport::http2::server_handshake(
                    tls,
                    identity,
                    limits,
                    Instant::now() + CASE_TIMEOUT,
                )
                .await
            });
            let socket = TcpStream::connect(address).await.map_err(display_error)?;
            let client_tls = ClientTls::new(Arc::new(pki.client_config()), server_name());
            let (identity, tls) = client_tls
                .connect(socket, Instant::now() + CASE_TIMEOUT)
                .await
                .map_err(display_error)?;
            let handshake = mesh_transport::http2::client_handshake(
                tls,
                identity,
                limits,
                Instant::now() + CASE_TIMEOUT,
            )
            .await
            .map_err(display_error)?;
            let mut server_connection = timeout(CASE_TIMEOUT, server_task)
                .await
                .map_err(display_error)?
                .map_err(display_error)?
                .map_err(display_error)?;
            let (pending_tx, server) = mpsc::channel(16);
            let server_driver = tokio::spawn(async move {
                loop {
                    let pending = match timeout(CASE_TIMEOUT, server_connection.accept()).await {
                        Ok(Ok(Some(pending))) => pending,
                        Ok(Ok(None)) => return Ok(()),
                        Ok(Err(error)) => return Err(display_error(error)),
                        Err(_) => continue,
                    };
                    if pending_tx.send(pending).await.is_err() {
                        return Ok(());
                    }
                }
            });
            let client_driver = tokio::spawn(handshake.driver);
            Ok(H2Fixture {
                client: Arc::new(handshake.client),
                server,
                client_driver,
                server_driver,
            })
        })
    }

    fn client(fixture: &Self::Fixture) -> Self::Client {
        Arc::clone(&fixture.client)
    }

    fn server(fixture: &mut Self::Fixture) -> &mut Self::Server {
        &mut fixture.server
    }

    fn shutdown(fixture: Self::Fixture) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            fixture.client_driver.abort();
            fixture.server_driver.abort();
            let _ = fixture.client_driver.await;
            let _ = fixture.server_driver.await;
        })
    }

    fn open<'a>(
        client: &'a Self::Client,
        path: String,
        _deadline: Instant,
    ) -> OpenFuture<'a, Self> {
        Box::pin(async move {
            let stream = client.open(request(&path)).await.map_err(display_error)?;
            Ok(stream.split())
        })
    }

    fn accept<'a>(
        server: &'a mut Self::Server,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Self::ServerStream, String>> {
        Box::pin(async move {
            let pending = timeout_at(deadline, server.recv())
                .await
                .map_err(display_error)?
                .ok_or_else(|| "HTTP/2 connection ended before request admission".to_owned())?;
            Ok(pending.admit().1)
        })
    }

    fn split_server(stream: Self::ServerStream) -> (Self::ServerSend, Self::ServerRecv) {
        stream.split()
    }

    fn finish_request<'a>(
        send: &'a mut Self::ClientSend,
        _deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { send.finish().await.map_err(display_error) })
    }

    fn send_request_chunk<'a>(
        send: &'a mut Self::ClientSend,
        bytes: Bytes,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            send.send_chunk_until(bytes, deadline)
                .await
                .map_err(display_error)
        })
    }

    fn receive_request_chunk<'a>(
        recv: &'a mut Self::ServerRecv,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Option<Bytes>, String>> {
        Box::pin(async move { recv.recv_chunk_until(deadline).await.map_err(display_error) })
    }

    fn cancel_request(send: &mut Self::ClientSend) {
        send.cancel();
    }

    fn receive_response<'a>(
        recv: &'a mut Self::ClientRecv,
        _deadline: Instant,
    ) -> BoxFuture<'a, Result<StatusCode, String>> {
        Box::pin(async move {
            recv.recv_response()
                .await
                .map(|response| response.status())
                .map_err(display_error)
        })
    }

    fn receive_chunk<'a>(
        recv: &'a mut Self::ClientRecv,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Option<Bytes>, String>> {
        Box::pin(async move { recv.recv_chunk_until(deadline).await.map_err(display_error) })
    }

    fn send_response<'a>(
        send: &'a mut Self::ServerSend,
        _deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            send.send_response(Response::new(()))
                .await
                .map_err(display_error)
        })
    }

    fn send_chunk<'a>(
        send: &'a mut Self::ServerSend,
        bytes: Bytes,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            send.send_chunk_until(bytes, deadline)
                .await
                .map_err(display_error)
        })
    }

    fn finish_response<'a>(
        send: &'a mut Self::ServerSend,
        _deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { send.finish().await.map_err(display_error) })
    }
}

#[cfg(feature = "http3")]
struct H3Fixture {
    client: Arc<mesh_transport::http3::PeerClient>,
    server: mpsc::Receiver<mesh_transport::http3::PendingRequest>,
    server_driver: JoinHandle<Result<(), String>>,
    _client_endpoint: quinn::Endpoint,
    _server_endpoint: quinn::Endpoint,
}

#[cfg(feature = "http3")]
struct Http3;

#[cfg(feature = "http3")]
impl Carrier for Http3 {
    type Client = Arc<mesh_transport::http3::PeerClient>;
    type Server = mpsc::Receiver<mesh_transport::http3::PendingRequest>;
    type ClientSend = mesh_transport::http3::PeerSend;
    type ClientRecv = mesh_transport::http3::PeerRecv;
    type ServerStream = mesh_transport::http3::ServerStream;
    type ServerSend = mesh_transport::http3::ServerSend;
    type ServerRecv = mesh_transport::http3::ServerRecv;
    type Fixture = H3Fixture;

    const NAME: &'static str = "h3";
    const FLOW_CONTROL_WINDOW_BYTES: usize = 32 * 1024;

    fn is_cancelled(error: &str) -> bool {
        error == "HTTP/3 peer cancelled the stream"
    }

    fn observe_response_reset(
        send: &mut Self::ServerSend,
        deadline: Instant,
    ) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move {
            // A successful write can precede delivery of the peer's STOP_SENDING.
            // Probe at a bounded rate until the wire reports the typed reset.
            loop {
                Self::send_chunk(send, Bytes::from_static(b"r"), deadline).await?;
                timeout_at(deadline, tokio::time::sleep(Duration::from_millis(1)))
                    .await
                    .map_err(display_error)?;
            }
        })
    }

    fn connect<'a>(pki: &'a Pki) -> BoxFuture<'a, Result<Self::Fixture, String>> {
        Box::pin(async move {
            use mesh_transport::http3::{ClientTls, Limits, PeerClient, ServerTls};
            // Fit the 128 KiB reference qualification while keeping one stream
            // and the existing 4 KiB carrier chunk bound.
            let limits = Limits {
                stream_body_bytes: 256 * 1024,
                connection_body_bytes: 256 * 1024,
                streams: 1,
                chunk_bytes: 4 * 1024,
                header_bytes: 16 * 1024,
            };
            let server_tls = ServerTls::new(Arc::new(pki.server_config()));
            let server_config = server_tls
                .server_config(quinn::TransportConfig::default(), limits)
                .map_err(display_error)?;
            let server_endpoint =
                quinn::Endpoint::server(server_config, SocketAddr::from(([127, 0, 0, 1], 0)))
                    .map_err(display_error)?;
            let address = server_endpoint.local_addr().map_err(display_error)?;
            let client_endpoint = quinn::Endpoint::client(SocketAddr::from(([127, 0, 0, 1], 0)))
                .map_err(display_error)?;
            let accepting_endpoint = server_endpoint.clone();
            let server_task = tokio::spawn(async move {
                let incoming = timeout(CASE_TIMEOUT, accepting_endpoint.accept())
                    .await
                    .map_err(display_error)?
                    .ok_or_else(|| "HTTP/3 endpoint stopped before accept".to_owned())?;
                let connection = timeout(CASE_TIMEOUT, incoming)
                    .await
                    .map_err(display_error)?
                    .map_err(display_error)?;
                mesh_transport::http3::ServerConnection::new(
                    connection,
                    limits,
                    Instant::now() + CASE_TIMEOUT,
                )
                .await
                .map_err(display_error)
            });
            let client = PeerClient::connect(
                &client_endpoint,
                address,
                ClientTls::new(Arc::new(pki.client_config()), server_name()),
                quinn::TransportConfig::default(),
                limits,
                Instant::now() + CASE_TIMEOUT,
            )
            .await
            .map_err(display_error)?;
            let mut server_connection = timeout(CASE_TIMEOUT, server_task)
                .await
                .map_err(display_error)?
                .map_err(display_error)??;
            let (pending_tx, server) = mpsc::channel(16);
            let server_driver = tokio::spawn(async move {
                loop {
                    match server_connection
                        .accept_until(Instant::now() + CASE_TIMEOUT)
                        .await
                    {
                        Ok(Some(pending)) => {
                            if pending_tx.send(pending).await.is_err() {
                                return Ok(());
                            }
                        }
                        Ok(None) => return Ok(()),
                        Err(mesh_transport::http3::Error::Timeout) => continue,
                        Err(error) => return Err(display_error(error)),
                    }
                }
            });
            Ok(H3Fixture {
                client: Arc::new(client),
                server,
                server_driver,
                _client_endpoint: client_endpoint,
                _server_endpoint: server_endpoint,
            })
        })
    }

    fn client(fixture: &Self::Fixture) -> Self::Client {
        Arc::clone(&fixture.client)
    }

    fn server(fixture: &mut Self::Fixture) -> &mut Self::Server {
        &mut fixture.server
    }

    fn shutdown(mut fixture: Self::Fixture) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            fixture.client.close();
            fixture.server_driver.abort();
            let _ = (&mut fixture.server_driver).await;
        })
    }

    fn open<'a>(client: &'a Self::Client, path: String, deadline: Instant) -> OpenFuture<'a, Self> {
        Box::pin(async move {
            client
                .open_request(request(&path), deadline)
                .await
                .map_err(display_error)
        })
    }

    fn accept<'a>(
        server: &'a mut Self::Server,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Self::ServerStream, String>> {
        Box::pin(async move {
            let pending = timeout_at(deadline, server.recv())
                .await
                .map_err(display_error)?
                .ok_or_else(|| "HTTP/3 connection ended before request admission".to_owned())?;
            Ok(pending.admit().1)
        })
    }

    fn split_server(stream: Self::ServerStream) -> (Self::ServerSend, Self::ServerRecv) {
        stream.split()
    }

    fn finish_request<'a>(
        send: &'a mut Self::ClientSend,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { send.finish_until(deadline).await.map_err(display_error) })
    }

    fn send_request_chunk<'a>(
        send: &'a mut Self::ClientSend,
        bytes: Bytes,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            send.send_chunk_until(bytes, deadline)
                .await
                .map_err(display_error)
        })
    }

    fn receive_request_chunk<'a>(
        recv: &'a mut Self::ServerRecv,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Option<Bytes>, String>> {
        Box::pin(async move {
            recv.recv_chunk_until(deadline)
                .await
                .map(|chunk| chunk.map(|chunk| chunk.into_bytes()))
                .map_err(display_error)
        })
    }

    fn cancel_request(send: &mut Self::ClientSend) {
        send.cancel();
    }

    fn receive_response<'a>(
        recv: &'a mut Self::ClientRecv,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<StatusCode, String>> {
        Box::pin(async move {
            recv.recv_response_until(deadline)
                .await
                .map(|response| response.status())
                .map_err(display_error)
        })
    }

    fn receive_chunk<'a>(
        recv: &'a mut Self::ClientRecv,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<Option<Bytes>, String>> {
        Box::pin(async move {
            recv.recv_chunk_until(deadline)
                .await
                .map(|chunk| chunk.map(|chunk| chunk.into_bytes()))
                .map_err(display_error)
        })
    }

    fn send_response<'a>(
        send: &'a mut Self::ServerSend,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            send.send_response_until(Response::new(()), deadline)
                .await
                .map_err(display_error)
        })
    }

    fn send_chunk<'a>(
        send: &'a mut Self::ServerSend,
        bytes: Bytes,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            send.send_chunk_until(bytes, deadline)
                .await
                .map_err(display_error)
        })
    }

    fn finish_response<'a>(
        send: &'a mut Self::ServerSend,
        deadline: Instant,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move { send.finish_until(deadline).await.map_err(display_error) })
    }
}

fn display_error(error: impl std::fmt::Display) -> String {
    error.to_string()
}

struct ScheduleRun {
    participants: Vec<FaultParticipant>,
    controller: JoinHandle<Result<FaultTrace, String>>,
}

fn start_schedule(seed: u64, steps: &[(&str, &str)]) -> Result<ScheduleRun, String> {
    let mut schedule = FaultSchedule::new(seed);
    schedule
        .note_real_time_dependency("loopback-socket")
        .map_err(display_error)?;
    schedule
        .note_real_time_dependency("operation-deadline")
        .map_err(display_error)?;
    schedule
        .note_real_time_dependency("hedge-delay")
        .map_err(display_error)?;
    for (participant, event) in steps {
        schedule
            .push_step(*participant, *event)
            .map_err(display_error)?;
    }
    let trace = schedule.trace();
    let mut run = schedule.start();
    let participants = steps
        .iter()
        .map(|(name, _)| {
            run.participant(*name, BARRIER_TIMEOUT)
                .map_err(display_error)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let event_count = trace.steps().len();
    let controller = tokio::task::spawn_blocking(move || {
        for _ in 0..event_count {
            run.release_next(BARRIER_TIMEOUT).map_err(display_error)?;
        }
        run.finish().map_err(display_error)
    });
    Ok(ScheduleRun {
        participants,
        controller,
    })
}

async fn release_step(participant: FaultParticipant, event: &'static str) -> Result<(), String> {
    tokio::task::spawn_blocking(move || participant.step(event).map_err(display_error))
        .await
        .map_err(display_error)?
}

enum FlowRecovery {
    Cancel(FaultParticipant),
    Drain(FaultParticipant),
}

async fn qualify_flow_control_saturation<C: Carrier>(
    client: &C::Client,
    server: &mut C::Server,
    ledger: &ResourceLedger,
    flow_blocked: FaultParticipant,
    recovery: FlowRecovery,
    flow_finished: FaultParticipant,
) -> TestResult<(usize, ResourceSnapshot, ResourceSnapshot)> {
    let deadline = Instant::now() + CASE_TIMEOUT;
    let (mut request_send, mut response_recv) =
        C::open(client, "/flow-control-saturation".to_owned(), deadline)
            .await
            .map_err(io::Error::other)?;
    C::finish_request(&mut request_send, deadline)
        .await
        .map_err(io::Error::other)?;

    let stream_lease = ledger
        .hold(ResourceKind::Streams, 1)
        .map_err(io::Error::other)?;
    let stream = C::accept(server, deadline)
        .await
        .map_err(io::Error::other)?;
    let (mut response_send, mut request_recv) = C::split_server(stream);
    require_empty_request::<C>(&mut request_recv, deadline)
        .await
        .map_err(io::Error::other)?;
    drop(request_recv);
    C::send_response(&mut response_send, deadline)
        .await
        .map_err(io::Error::other)?;

    let (blocked_tx, blocked_rx) = oneshot::channel();
    let task_ledger = ledger.clone();
    let send_task = tokio::spawn(async move {
        let _task = task_ledger
            .hold(ResourceKind::Tasks, 1)
            .expect("flow-control task counter has room");
        let mut written = 0;
        for _ in 0..MAX_FLOW_CONTROL_CHUNKS {
            let chunk = Bytes::from(vec![b'f'; FLOW_CONTROL_CHUNK_BYTES]);
            let mut write = C::send_chunk(&mut response_send, chunk, deadline);
            match poll_fn(|context| Poll::Ready(write.as_mut().poll(context))).await {
                Poll::Ready(Ok(())) => written += FLOW_CONTROL_CHUNK_BYTES,
                Poll::Ready(Err(error)) => {
                    return Err(format!(
                        "{} send failed before flow-control saturation: {error}",
                        C::NAME
                    ));
                }
                Poll::Pending => {
                    release_step(flow_blocked, "send_pending").await?;
                    let _ = blocked_tx.send(written);
                    timeout_at(deadline, write)
                        .await
                        .map_err(display_error)?
                        .map_err(display_error)?;
                    written += FLOW_CONTROL_CHUNK_BYTES;
                    C::finish_response(&mut response_send, deadline).await?;
                    return Ok(written);
                }
            }
        }
        Err(format!(
            "{} send did not reach flow control within {MAX_FLOW_CONTROL_CHUNKS} chunks",
            C::NAME
        ))
    });

    let status = timeout_at(deadline, C::receive_response(&mut response_recv, deadline))
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?;
    assert_eq!(status, StatusCode::OK);
    let bytes_before_block = timeout(CASE_TIMEOUT, blocked_rx)
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?;
    assert!(
        bytes_before_block > 0,
        "{} send blocked before accepting any response bytes",
        C::NAME
    );
    assert!(
        bytes_before_block <= C::FLOW_CONTROL_WINDOW_BYTES,
        "{} send crossed its advertised stream window: sent {bytes_before_block}, window {}",
        C::NAME,
        C::FLOW_CONTROL_WINDOW_BYTES
    );
    assert!(
        bytes_before_block + FLOW_CONTROL_CHUNK_BYTES >= C::FLOW_CONTROL_WINDOW_BYTES,
        "{} send stopped more than one chunk below its advertised stream window: sent {bytes_before_block}, window {}",
        C::NAME,
        C::FLOW_CONTROL_WINDOW_BYTES
    );
    assert!(
        !send_task.is_finished(),
        "{} blocked send completed before receive credit was released",
        C::NAME
    );
    let saturated_snapshot = ledger.snapshot();
    assert_eq!(saturated_snapshot.streams, 1);
    assert_eq!(saturated_snapshot.tasks, 1);

    match recovery {
        FlowRecovery::Cancel(participant) => {
            C::cancel_request(&mut request_send);
            drop(response_recv);
            release_step(participant, "stop_without_releasing_credit")
                .await
                .map_err(io::Error::other)?;
            let outcome = timeout_at(deadline, send_task).await??;
            assert!(
                matches!(&outcome, Err(error) if C::is_cancelled(error)),
                "blocked send ended without a typed reset: {outcome:?}"
            );
            release_step(flow_finished, "send_reset")
                .await
                .map_err(io::Error::other)?;
        }
        FlowRecovery::Drain(participant) => {
            let mut bytes_received = 0;
            let mut credit_participant = Some(participant);
            loop {
                let chunk = C::receive_chunk(&mut response_recv, deadline)
                    .await
                    .map_err(io::Error::other)?;
                let Some(chunk) = chunk else {
                    break;
                };
                assert!(
                    chunk.iter().all(|byte| *byte == b'f'),
                    "{} flow-control response bytes changed",
                    C::NAME
                );
                bytes_received += chunk.len();
                drop(chunk);
                if let Some(participant) = credit_participant.take() {
                    release_step(participant, "drain_started")
                        .await
                        .map_err(io::Error::other)?;
                }
            }

            let bytes_sent = timeout_at(deadline, send_task)
                .await??
                .map_err(io::Error::other)?;
            assert_eq!(
                bytes_sent,
                bytes_before_block + FLOW_CONTROL_CHUNK_BYTES,
                "{} did not complete exactly the blocked chunk after receive credit",
                C::NAME
            );
            assert_eq!(bytes_received, bytes_sent);
            release_step(flow_finished, "send_resumed")
                .await
                .map_err(io::Error::other)?;
        }
    }
    drop(request_send);
    drop(stream_lease);
    let recovered_snapshot = ledger.snapshot();
    assert!(
        recovered_snapshot.is_baseline(),
        "{} retained resources after flow-control recovery: {recovered_snapshot}",
        C::NAME
    );
    Ok((bytes_before_block, saturated_snapshot, recovered_snapshot))
}

struct Exact(Vec<u8>, Vec<u8>);

impl Verifier for Exact {
    fn update(&mut self, chunk: &[u8]) {
        self.0.extend_from_slice(chunk);
    }

    fn finish(self) -> bool {
        self.0 == self.1
    }
}

/// Real on-disk private file. `owner` unlinks it when a cancelled verifier
/// future is dropped; `file` is declared first so its handle closes first.
struct PrivateStage {
    file: Option<tokio::fs::File>,
    _owner: Option<tempfile::NamedTempFile>,
    path: PathBuf,
    _file_lease: mesh_test_support::cancellation::ResourceLease,
    _body_lease: mesh_test_support::cancellation::ResourceLease,
    _reservation_lease: mesh_test_support::cancellation::ResourceLease,
}

impl PrivateStage {
    fn new(directory: &Path, ledger: &ResourceLedger) -> io::Result<Self> {
        Self::new_with_bytes(directory, ledger, OBJECT_BYTES)
    }

    fn new_with_bytes(
        directory: &Path,
        ledger: &ResourceLedger,
        expected_bytes: usize,
    ) -> io::Result<Self> {
        let owner = tempfile::NamedTempFile::new_in(directory)?;
        let path = owner.path().to_path_buf();
        let file = tokio::fs::File::from_std(owner.reopen()?);
        Ok(Self {
            file: Some(file),
            _owner: Some(owner),
            path,
            _file_lease: ledger
                .hold(ResourceKind::StagingFiles, 1)
                .map_err(io::Error::other)?,
            _body_lease: ledger
                .hold(ResourceKind::BodyBytes, expected_bytes)
                .map_err(io::Error::other)?,
            _reservation_lease: ledger
                .hold(ResourceKind::Reservations, 1)
                .map_err(io::Error::other)?,
        })
    }

    fn publish(mut self, destination: &Path) -> io::Result<()> {
        drop(self.file.take());
        self._owner
            .take()
            .expect("private stage owns its temporary file")
            .persist(destination)
            .map_err(|error| error.error)?;
        Ok(())
    }
}

impl tokio::io::AsyncRead for PrivateStage {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(self.file.as_mut().expect("private stage is open")).poll_read(context, buffer)
    }
}

impl AsyncWrite for PrivateStage {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(self.file.as_mut().expect("private stage is open")).poll_write(context, bytes)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.file.as_mut().expect("private stage is open")).poll_flush(context)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.file.as_mut().expect("private stage is open")).poll_shutdown(context)
    }
}

struct GatedStage {
    stage: PrivateStage,
    written: usize,
    block_after: usize,
    entered: Option<oneshot::Sender<()>>,
    participant: Option<FaultParticipant>,
    released: Option<oneshot::Sender<Result<(), String>>>,
    notify: Option<oneshot::Sender<()>>,
    hold: Option<Arc<Notify>>,
    blocked: bool,
}

impl GatedStage {
    fn new(
        stage: PrivateStage,
        block_after: usize,
        participant: FaultParticipant,
    ) -> (
        Self,
        oneshot::Receiver<()>,
        oneshot::Receiver<Result<(), String>>,
    ) {
        let (entered, entered_rx) = oneshot::channel();
        let (released, released_rx) = oneshot::channel();
        (
            Self {
                stage,
                written: 0,
                block_after,
                entered: Some(entered),
                participant: Some(participant),
                released: Some(released),
                notify: None,
                hold: None,
                blocked: false,
            },
            entered_rx,
            released_rx,
        )
    }

    fn open(stage: PrivateStage) -> Self {
        Self {
            stage,
            written: 0,
            block_after: usize::MAX,
            entered: None,
            participant: None,
            released: None,
            notify: None,
            hold: None,
            blocked: false,
        }
    }

    fn hold_after(stage: PrivateStage, block_after: usize, hold: Arc<Notify>) -> Self {
        Self {
            stage,
            written: 0,
            block_after,
            entered: None,
            participant: None,
            released: None,
            notify: None,
            hold: Some(hold),
            blocked: false,
        }
    }

    fn notify_on_block(mut self, notify: oneshot::Sender<()>) -> Self {
        self.notify = Some(notify);
        self
    }

    fn enter_barrier(&mut self) {
        if self.blocked {
            return;
        }
        self.blocked = true;
        if let Some(entered) = self.entered.take() {
            let _ = entered.send(());
        }
        if let Some(notify) = self.notify.take() {
            let _ = notify.send(());
        }
        if let Some(hold) = self.hold.take() {
            hold.notify_one();
        }
        match (self.participant.take(), self.released.take()) {
            (Some(participant), Some(released)) => {
                tokio::runtime::Handle::current().spawn_blocking(move || {
                    let result = participant.step("write_blocked").map_err(display_error);
                    let _ = released.send(result);
                });
            }
            (None, None) => {}
            _ => unreachable!("stage barrier participant and release are paired"),
        }
    }
}

impl tokio::io::AsyncRead for GatedStage {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stage).poll_read(context, buffer)
    }
}

impl AsyncWrite for GatedStage {
    fn poll_write(
        self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.written >= this.block_after {
            if !this.blocked {
                // A Tokio file can accept a write before its background I/O
                // completes. Observe the private prefix only after it is flushed.
                std::task::ready!(Pin::new(&mut this.stage).poll_flush(context))?;
                this.enter_barrier();
            }
            return Poll::Pending;
        }
        let allowed = (this.block_after - this.written).min(bytes.len());
        match Pin::new(&mut this.stage).poll_write(context, &bytes[..allowed]) {
            Poll::Ready(Ok(written)) => {
                this.written += written;
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }

    fn poll_flush(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stage).poll_flush(context)
    }

    fn poll_shutdown(self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stage).poll_shutdown(context)
    }
}

struct ReferenceDigestVerifier {
    digest: Sha256,
    expected: [u8; 32],
}

impl ReferenceDigestVerifier {
    fn new(expected: &[u8]) -> Self {
        Self {
            digest: Sha256::new(),
            expected: Sha256::digest(expected).into(),
        }
    }
}

impl Verifier for ReferenceDigestVerifier {
    fn update(&mut self, chunk: &[u8]) {
        self.digest.update(chunk);
    }

    fn finish(self) -> bool {
        let digest: [u8; 32] = self.digest.finalize().into();
        digest == self.expected
    }
}

struct PeerBodyReader {
    reader: DuplexStream,
    _pump: AbortOnDrop<Result<(), String>>,
}

enum ReferenceReader {
    Peer(PeerBodyReader),
    Disk(std::io::Cursor<Bytes>),
}

impl tokio::io::AsyncRead for ReferenceReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.as_mut().get_mut() {
            Self::Peer(reader) => Pin::new(&mut reader.reader).poll_read(context, buffer),
            Self::Disk(reader) => Pin::new(reader).poll_read(context, buffer),
        }
    }
}

struct DiskReferenceStore {
    disk: Arc<DiskStore>,
    stage_directory: PathBuf,
    ledger: ResourceLedger,
    stage_paths: mpsc::UnboundedSender<PathBuf>,
    cancel_stage_entered: Arc<Notify>,
    commits: AtomicUsize,
    opens: AtomicUsize,
}

impl DiskReferenceStore {
    fn reference_key(reference: &Bytes) -> Vec<u8> {
        let mut key = b"joined-reference-v1\0".to_vec();
        key.extend_from_slice(reference);
        key
    }
}

impl ReferenceStore for DiskReferenceStore {
    type Reference = Bytes;
    type Stage = GatedStage;
    type Reader = ReferenceReader;
    type Error = io::Error;

    fn reference_for(&self, key: &[u8], version: &[u8]) -> Result<Self::Reference, Self::Error> {
        let key_len = u32::try_from(key.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "key is too large"))?;
        let version_len = u32::try_from(version.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "version is too large"))?;
        let mut reference = Vec::with_capacity(8 + key.len() + version.len());
        reference.extend_from_slice(&key_len.to_be_bytes());
        reference.extend_from_slice(key);
        reference.extend_from_slice(&version_len.to_be_bytes());
        reference.extend_from_slice(version);
        Ok(Bytes::from(reference))
    }

    fn encode_reference(&self, reference: &Self::Reference) -> Result<Bytes, Self::Error> {
        Ok(reference.clone())
    }

    fn decode_reference(&self, encoded: &[u8]) -> Result<Self::Reference, Self::Error> {
        Ok(Bytes::copy_from_slice(encoded))
    }

    fn validate_reference(
        &self,
        reference: &Self::Reference,
        key: &[u8],
        version: &[u8],
    ) -> Result<bool, Self::Error> {
        Ok(reference == &self.reference_for(key, version)?)
    }

    async fn create_stage(
        &self,
        key: &[u8],
        _version: &[u8],
        expected_len: u64,
        deadline: Instant,
    ) -> Result<Self::Stage, Self::Error> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "reference stage deadline elapsed",
            ));
        }
        let expected_bytes = usize::try_from(expected_len)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "stage is too large"))?;
        let stage =
            PrivateStage::new_with_bytes(&self.stage_directory, &self.ledger, expected_bytes)?;
        self.stage_paths
            .send(stage.path.clone())
            .map_err(|_| io::Error::other("stage path observer closed"))?;
        if key == CANCELLED_REFERENCE_KEY {
            Ok(GatedStage::hold_after(
                stage,
                REFERENCE_PREFIX_BYTES,
                Arc::clone(&self.cancel_stage_entered),
            ))
        } else {
            Ok(GatedStage::open(stage))
        }
    }

    async fn open_reference(
        &self,
        reference: &Self::Reference,
        deadline: Instant,
    ) -> Result<Self::Reader, Self::Error> {
        if Instant::now() >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "reference read deadline elapsed",
            ));
        }
        let hit = self
            .disk
            .get(&Self::reference_key(reference))
            .await
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "reference is absent"))?;
        self.opens.fetch_add(1, Ordering::AcqRel);
        Ok(ReferenceReader::Disk(std::io::Cursor::new(hit.value)))
    }

    async fn commit_verified(
        &self,
        reference: &Self::Reference,
        stage: &mut Verified<mesh_cache_distributed::reference::AdmittedStage<Self::Stage>>,
        expires_at: Instant,
        deadline: Instant,
    ) -> Result<(), ReferenceMutationError<Self::Error>> {
        if Instant::now() >= deadline {
            return Err(ReferenceMutationError::new(
                FailureCertainty::NotApplied,
                io::Error::new(io::ErrorKind::TimedOut, "reference commit deadline elapsed"),
            ));
        }
        let stage_path = &stage.as_inner().as_inner().stage.path;
        let value = tokio::fs::read(stage_path)
            .await
            .map_err(|error| ReferenceMutationError::new(FailureCertainty::NotApplied, error))?;
        if value.len() as u64 != stage.bytes_written() {
            return Err(ReferenceMutationError::new(
                FailureCertainty::NotApplied,
                io::Error::new(io::ErrorKind::InvalidData, "verified stage length changed"),
            ));
        }
        let ttl = expires_at.saturating_duration_since(Instant::now());
        if ttl.is_zero() {
            return Err(ReferenceMutationError::new(
                FailureCertainty::NotApplied,
                io::Error::new(io::ErrorKind::TimedOut, "reference expired before commit"),
            ));
        }
        match tokio::time::timeout_at(
            deadline,
            self.disk.put(&Self::reference_key(reference), &value, ttl),
        )
        .await
        {
            Ok(Ok(())) => {
                self.commits.fetch_add(1, Ordering::AcqRel);
                Ok(())
            }
            Ok(Err(error)) => Err(ReferenceMutationError::new(
                FailureCertainty::NotApplied,
                io::Error::other(error),
            )),
            Err(_) => Err(ReferenceMutationError::new(
                FailureCertainty::Unknown,
                io::Error::new(
                    io::ErrorKind::TimedOut,
                    "reference commit outcome is unknown",
                ),
            )),
        }
    }
}

async fn open_peer_reference_reader<C: Carrier>(
    client: C::Client,
    path: &'static str,
    ledger: ResourceLedger,
    deadline: Instant,
) -> io::Result<ReferenceReader> {
    let (send, mut recv) = C::open(&client, path.to_owned(), deadline)
        .await
        .map_err(io::Error::other)?;
    let mut send = CancelOnDrop::<C> { send, armed: true };
    C::finish_request(&mut send.send, deadline)
        .await
        .map_err(io::Error::other)?;
    let status = C::receive_response(&mut recv, deadline)
        .await
        .map_err(io::Error::other)?;
    if status != StatusCode::OK {
        return Err(io::Error::other(format!(
            "reference peer returned {status}"
        )));
    }
    let (writer, reader) = duplex(32 * 1024);
    let pump = tokio::spawn(async move {
        let mut send = send;
        let result = pump_response::<C>(recv, writer, ledger, deadline).await;
        if result.is_ok() {
            send.armed = false;
        }
        result
    });
    Ok(ReferenceReader::Peer(PeerBodyReader {
        reader,
        _pump: AbortOnDrop(Some(pump)),
    }))
}

async fn send_reference_response<C: Carrier>(
    server: &mut C::Server,
    value: Bytes,
    deadline: Instant,
) -> Result<(), String> {
    let stream = C::accept(server, deadline).await?;
    let (mut send, mut recv) = C::split_server(stream);
    require_empty_request::<C>(&mut recv, deadline).await?;
    C::send_response(&mut send, deadline).await?;
    for chunk in value.chunks(4 * 1024) {
        C::send_chunk(&mut send, Bytes::copy_from_slice(chunk), deadline).await?;
    }
    C::finish_response(&mut send, deadline).await
}

fn spawn_reference_fill<C: Carrier>(
    coordinator: Arc<ReferenceCoordinator<InMemoryBackend>>,
    store: Arc<DiskReferenceStore>,
    client: C::Client,
    ledger: ResourceLedger,
    key: Bytes,
    version: Bytes,
    expected: Bytes,
    path: &'static str,
    deadline: Instant,
) -> JoinHandle<Result<Option<VerifiedObject<GatedStage>>, ReferenceError<io::Error>>> {
    tokio::spawn(async move {
        let _task = ledger
            .hold(ResourceKind::Tasks, 1)
            .expect("reference task counter has room");
        let source_ledger = ledger.clone();
        coordinator
            .get_or_fill(
                store.as_ref(),
                &key,
                &version,
                expected.len() as u64,
                Duration::from_secs(10),
                deadline,
                || ReferenceDigestVerifier::new(&expected),
                move || async move {
                    open_peer_reference_reader::<C>(client, path, source_ledger, deadline)
                        .await
                        .map(Some)
                },
            )
            .await
    })
}

async fn pump_response<C: Carrier>(
    mut recv: C::ClientRecv,
    mut writer: DuplexStream,
    ledger: ResourceLedger,
    deadline: Instant,
) -> Result<(), String> {
    let _task = ledger.hold(ResourceKind::Tasks, 1).map_err(display_error)?;
    loop {
        let Some(chunk) = C::receive_chunk(&mut recv, deadline).await? else {
            return Ok(());
        };
        writer.write_all(&chunk).await.map_err(display_error)?;
    }
}

async fn pump_request<C: Carrier>(
    mut recv: C::ServerRecv,
    mut writer: DuplexStream,
    ledger: ResourceLedger,
    deadline: Instant,
) -> Result<(), String> {
    let _task = ledger.hold(ResourceKind::Tasks, 1).map_err(display_error)?;
    loop {
        let Some(chunk) = C::receive_request_chunk(&mut recv, deadline).await? else {
            return Ok(());
        };
        writer.write_all(&chunk).await.map_err(display_error)?;
    }
}

async fn require_empty_request<C: Carrier>(
    recv: &mut C::ServerRecv,
    deadline: Instant,
) -> Result<(), String> {
    if C::receive_request_chunk(recv, deadline).await?.is_some() {
        return Err("GET request unexpectedly carried a body".to_owned());
    }
    Ok(())
}

struct AbortOnDrop<T>(Option<JoinHandle<T>>);

impl<T> AbortOnDrop<T> {
    async fn join(mut self) -> Result<T, tokio::task::JoinError> {
        self.0.take().expect("task handle is present").await
    }
}

impl<T> Drop for AbortOnDrop<T> {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

struct CancelOnDrop<C: Carrier> {
    send: C::ClientSend,
    armed: bool,
}

impl<C: Carrier> Drop for CancelOnDrop<C> {
    fn drop(&mut self) {
        if self.armed {
            C::cancel_request(&mut self.send);
        }
    }
}

async fn fetch_speculative<C: Carrier>(
    client: C::Client,
    path: String,
    stage: GatedStage,
    ledger: ResourceLedger,
    deadline: Instant,
) -> Result<Option<Verified<GatedStage>>, String> {
    let _task = ledger.hold(ResourceKind::Tasks, 1).map_err(display_error)?;
    let _stream = ledger
        .hold(ResourceKind::Streams, 1)
        .map_err(display_error)?;
    let (send, mut recv) = C::open(&client, path, deadline).await?;
    let mut send = CancelOnDrop::<C> { send, armed: true };
    C::finish_request(&mut send.send, deadline).await?;
    let status = C::receive_response(&mut recv, deadline).await?;
    if status != StatusCode::OK {
        return Err(format!("speculative response returned {status}"));
    }

    let (writer, reader) = duplex(OBJECT_BYTES);
    let pump = tokio::spawn(pump_response::<C>(recv, writer, ledger.clone(), deadline));
    let pump = AbortOnDrop(Some(pump));
    let result = verify_to_stage(
        reader,
        stage,
        Exact(Vec::new(), vec![b's'; OBJECT_BYTES]),
        OBJECT_BYTES as u64,
        OBJECT_BYTES as u64,
        deadline,
    )
    .await
    .map_err(display_error)?;
    pump.join()
        .await
        .map_err(display_error)?
        .map_err(display_error)?;
    send.armed = false;
    drop(send);
    Ok(Some(result))
}

async fn run_case<C: Carrier>() -> TestResult {
    let pki = Pki::new();
    let mut fixture = C::connect(&pki).await.map_err(io::Error::other)?;
    let client = C::client(&fixture);
    let ledger = ResourceLedger::default();
    let link = LinkUsage::new(1);
    let directory = tempfile::tempdir()?;

    for repetition in 0..REPETITIONS {
        let baseline = ledger.snapshot();
        assert!(
            baseline.is_baseline(),
            "leaked before repetition: {baseline}"
        );
        let schedule = start_schedule(
            0x360_000 + repetition as u64,
            &[
                ("queued", "open_pending"),
                ("queued_cancel", "open_dropped"),
                ("stage", "write_blocked"),
                ("sibling_queued", "open_pending"),
                ("client_cancel", "stream_reset"),
                ("server_cancel", "reset_observed"),
                ("sibling", "completed"),
                ("upload_stage", "write_blocked"),
                ("upload_cancel", "stream_reset"),
                ("upload_server", "reset_observed"),
                ("spec_slow_prefix", "prefix_sent"),
                ("spec_slow_stage", "write_blocked"),
                ("spec_fast_complete", "response_finished"),
                ("spec_slow_reset", "reset_observed"),
                ("flow_cancel_blocked", "send_pending"),
                ("flow_cancel", "stop_without_releasing_credit"),
                ("flow_cancelled", "send_reset"),
                ("flow_blocked", "send_pending"),
                ("flow_credit", "drain_started"),
                ("flow_resumed", "send_resumed"),
            ],
        )
        .map_err(io::Error::other)?;
        let mut participants = schedule.participants.into_iter();
        let queued_pending = participants.next().expect("queued event");
        let queued_cancelled = participants.next().expect("queued cancellation event");
        let stage_blocked = participants.next().expect("private stage event");
        let sibling_pending = participants.next().expect("sibling queued event");
        let client_cancelled = participants.next().expect("client cancellation event");
        let server_reset = participants.next().expect("server reset event");
        let sibling_completed = participants.next().expect("sibling completion event");
        let upload_stage_blocked = participants.next().expect("upload stage event");
        let upload_cancelled = participants.next().expect("upload cancellation event");
        let upload_server_reset = participants.next().expect("upload server reset event");
        let spec_slow_prefix = participants.next().expect("speculative prefix event");
        let spec_slow_stage = participants.next().expect("speculative stage event");
        let spec_fast_complete = participants.next().expect("speculative winner event");
        let spec_slow_reset = participants.next().expect("speculative loser reset event");
        let flow_cancel_blocked = participants.next().expect("blocked send before cancel");
        let flow_cancel = participants.next().expect("blocked send cancellation");
        let flow_cancelled = participants.next().expect("blocked send reset");
        let flow_blocked = participants.next().expect("flow-control blocked event");
        let flow_credit = participants.next().expect("flow-control credit event");
        let flow_resumed = participants.next().expect("flow-control resumed event");
        let controller = schedule.controller;

        let deadline = Instant::now() + CASE_TIMEOUT;
        let admitted = link.streams().acquire().await?;
        let (mut send, recv) = C::open(&client, "/cache-download-cancel".to_owned(), deadline)
            .await
            .map_err(io::Error::other)?;
        C::finish_request(&mut send, deadline)
            .await
            .map_err(io::Error::other)?;
        let stream_lease = ledger
            .hold(ResourceKind::Streams, 1)
            .map_err(io::Error::other)?;
        let stream = C::accept(C::server(&mut fixture), deadline)
            .await
            .map_err(io::Error::other)?;
        let (server_send, mut server_recv) = C::split_server(stream);
        require_empty_request::<C>(&mut server_recv, deadline)
            .await
            .map_err(io::Error::other)?;

        // Poll the shared link admission before opening any carrier stream.
        // The first request owns the link's only stream place.
        let queued_client = C::client(&fixture);
        let queued_permits = Arc::clone(link.streams());
        let queued_ledger = ledger.clone();
        let (queued_tx, queued_rx) = oneshot::channel();
        let queued_task = tokio::spawn(async move {
            let _task = queued_ledger
                .hold(ResourceKind::Tasks, 1)
                .expect("task counter has room");
            let _queued = queued_ledger
                .hold(ResourceKind::QueuedSends, 1)
                .expect("send counter has room");
            let mut open = Box::pin(async {
                let _permit = queued_permits.acquire().await.map_err(display_error)?;
                C::open(&queued_client, "/queued-cancel".to_owned(), deadline).await
            });
            let mut queued_tx = Some(queued_tx);
            poll_fn(|context| match open.as_mut().poll(context) {
                Poll::Pending => {
                    if let Some(sender) = queued_tx.take() {
                        let _ = sender.send(());
                    }
                    Poll::Pending
                }
                Poll::Ready(result) => Poll::Ready(result),
            })
            .await
        });
        timeout_at(deadline, queued_rx)
            .await
            .map_err(|_| io::Error::other("second open never queued"))?
            .map_err(|_| io::Error::other("second open bypassed link admission"))?;
        let queued_snapshot = ledger.snapshot();
        assert_eq!(queued_snapshot.streams, 1, "active request was lost");
        assert_eq!(queued_snapshot.queued_sends, 1, "open did not queue");
        assert_eq!(queued_snapshot.tasks, 1, "queued task was not tracked");
        release_step(queued_pending, "open_pending")
            .await
            .map_err(io::Error::other)?;
        queued_task.abort();
        assert!(matches!(queued_task.await, Err(error) if error.is_cancelled()));
        release_step(queued_cancelled, "open_dropped")
            .await
            .map_err(io::Error::other)?;

        let mut recv = recv;
        // The server sends in small bounded chunks and keeps the response open
        // until the test cancels it after a real private-stage write.
        let (cancel_tx, cancel_rx) = oneshot::channel();
        let server_ledger = ledger.clone();
        let server_task = tokio::spawn(async move {
            let _task = server_ledger
                .hold(ResourceKind::Tasks, 1)
                .expect("task counter has room");
            let (mut server_send, _server_recv) = (server_send, server_recv);
            let deadline = Instant::now() + CASE_TIMEOUT;
            C::send_response(&mut server_send, deadline).await?;
            C::send_chunk(
                &mut server_send,
                Bytes::from(vec![b'c'; STAGE_PREFIX_BYTES]),
                deadline,
            )
            .await?;
            C::send_chunk(
                &mut server_send,
                Bytes::from(vec![b'c'; TRANSFERRED_BYTES - STAGE_PREFIX_BYTES]),
                deadline,
            )
            .await?;
            cancel_rx
                .await
                .map_err(|error| format!("cancel signal dropped: {error}"))?;
            C::observe_response_reset(&mut server_send, deadline).await
        });
        let response_status = timeout(CASE_TIMEOUT, C::receive_response(&mut recv, deadline))
            .await
            .map_err(display_error)?
            .map_err(io::Error::other)?;
        assert_eq!(response_status, StatusCode::OK);

        let (writer, reader) = duplex(OBJECT_BYTES);
        let pump_ledger = ledger.clone();
        let pump_task = tokio::spawn(pump_response::<C>(recv, writer, pump_ledger, deadline));
        let stage = PrivateStage::new(directory.path(), &ledger)?;
        let stage_path = stage.path.clone();
        let published_path = directory.path().join(format!("published-{repetition}"));
        let (stage, entered, released) = GatedStage::new(stage, STAGE_PREFIX_BYTES, stage_blocked);
        let expected = vec![b'c'; OBJECT_BYTES];
        let verify_ledger = ledger.clone();
        let verify_publish_path = published_path.clone();
        let verify_task = tokio::spawn(async move {
            let _task = verify_ledger
                .hold(ResourceKind::Tasks, 1)
                .expect("task counter has room");
            let verified = verify_to_stage(
                reader,
                stage,
                Exact(Vec::new(), expected),
                OBJECT_BYTES as u64,
                OBJECT_BYTES as u64,
                deadline,
            )
            .await?;
            verified.into_inner().stage.publish(&verify_publish_path)?;
            Ok::<(), mesh_cache_distributed::stream::VerifyError>(())
        });
        timeout(CASE_TIMEOUT, entered).await??;
        timeout(CASE_TIMEOUT, released)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        let stage_snapshot = ledger.snapshot();
        assert_eq!(stage_snapshot.streams, 1);
        assert_eq!(stage_snapshot.queued_sends, 0);
        assert_eq!(stage_snapshot.staging_files, 1);
        assert_eq!(stage_snapshot.body_bytes, OBJECT_BYTES);
        assert_eq!(stage_snapshot.reservations, 1);
        assert_eq!(
            tokio::fs::metadata(&stage_path).await?.len(),
            STAGE_PREFIX_BYTES as u64,
            "the private stage must contain a real written prefix before cancellation"
        );

        // Queue a real same-connection sibling while the cache stream is
        // active. It must remain pending until cancellation releases the
        // link's only stream place.
        let sibling_client = C::client(&fixture);
        let sibling_permits = Arc::clone(link.streams());
        let sibling_ledger = ledger.clone();
        let sibling_deadline = Instant::now() + CASE_TIMEOUT;
        let (sibling_queued_tx, sibling_queued_rx) = oneshot::channel();
        let sibling_task = tokio::spawn(async move {
            let _task = sibling_ledger
                .hold(ResourceKind::Tasks, 1)
                .expect("sibling task counter has room");
            let queued = sibling_ledger
                .hold(ResourceKind::QueuedSends, 1)
                .expect("sibling queue counter has room");
            let mut open = Box::pin(sibling_permits.acquire());
            let mut queued_notice = Some(sibling_queued_tx);
            let _permit = poll_fn(|context| match open.as_mut().poll(context) {
                Poll::Pending => {
                    if let Some(notice) = queued_notice.take() {
                        let _ = notice.send(());
                    }
                    Poll::Pending
                }
                Poll::Ready(result) => Poll::Ready(result),
            })
            .await
            .map_err(display_error)?;
            drop(queued);
            let (mut sibling_send, mut sibling_recv) = C::open(
                &sibling_client,
                "/same-connection-sibling".to_owned(),
                sibling_deadline,
            )
            .await?;
            let _stream = sibling_ledger
                .hold(ResourceKind::Streams, 1)
                .map_err(display_error)?;
            C::finish_request(&mut sibling_send, sibling_deadline).await?;
            let status = C::receive_response(&mut sibling_recv, sibling_deadline).await?;
            if status != StatusCode::OK {
                return Err(format!("sibling returned {status}"));
            }
            let chunk = C::receive_chunk(&mut sibling_recv, sibling_deadline)
                .await?
                .ok_or_else(|| "sibling response body was empty".to_owned())?;
            if chunk.as_ref() != b"final" {
                return Err("sibling response body did not match".to_owned());
            }
            if C::receive_chunk(&mut sibling_recv, sibling_deadline)
                .await?
                .is_some()
            {
                return Err("sibling response had trailing bytes".to_owned());
            }
            release_step(sibling_completed, "completed").await
        });
        timeout(CASE_TIMEOUT, sibling_queued_rx).await??;
        let sibling_queued_snapshot = ledger.snapshot();
        assert_eq!(sibling_queued_snapshot.streams, 1);
        assert_eq!(sibling_queued_snapshot.queued_sends, 1);
        assert_eq!(sibling_queued_snapshot.staging_files, 1);
        release_step(sibling_pending, "open_pending")
            .await
            .map_err(io::Error::other)?;

        C::cancel_request(&mut send);
        release_step(client_cancelled, "stream_reset")
            .await
            .map_err(io::Error::other)?;
        pump_task.abort();
        let pump_result = timeout_at(deadline, pump_task).await?;
        assert!(
            matches!(&pump_result, Err(error) if error.is_cancelled())
                || matches!(&pump_result, Ok(Err(error)) if C::is_cancelled(error)),
            "response pump must stop on cancellation"
        );
        verify_task.abort();
        assert!(verify_task.await.unwrap_err().is_cancelled());
        cancel_tx
            .send(())
            .map_err(|()| io::Error::other("response sender exited before reset"))?;
        let server_result = timeout(CASE_TIMEOUT, server_task)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        let server_error = server_result.expect_err("server send did not observe reset");
        assert!(
            C::is_cancelled(&server_error),
            "server saw a non-reset response error: {server_error}"
        );
        release_step(server_reset, "reset_observed")
            .await
            .map_err(io::Error::other)?;
        drop(send);
        drop(stream_lease);
        drop(admitted);

        let sibling_stream = C::accept(C::server(&mut fixture), sibling_deadline)
            .await
            .map_err(io::Error::other)?;
        let (mut sibling_server_send, mut sibling_server_recv) = C::split_server(sibling_stream);
        require_empty_request::<C>(&mut sibling_server_recv, sibling_deadline)
            .await
            .map_err(io::Error::other)?;
        C::send_response(&mut sibling_server_send, sibling_deadline)
            .await
            .map_err(io::Error::other)?;
        let connection_bytes = Arc::new(AtomicUsize::new(0));
        let body_budget = BodyBudget::new(Arc::clone(&connection_bytes), 8, 8, 8);
        let outgoing = body_budget
            .reserve_bytes(Bytes::from_static(b"final"))
            .map_err(|_| io::Error::other("test final body reservation failed"))?;
        let retained = outgoing.clone();
        let body_lease = ledger
            .hold(ResourceKind::BodyBytes, b"final".len())
            .map_err(io::Error::other)?;
        let reservation_lease = ledger
            .hold(ResourceKind::Reservations, 1)
            .map_err(io::Error::other)?;
        C::send_chunk(&mut sibling_server_send, outgoing, sibling_deadline)
            .await
            .map_err(io::Error::other)?;
        C::finish_response(&mut sibling_server_send, sibling_deadline)
            .await
            .map_err(io::Error::other)?;
        let sibling_result = timeout(CASE_TIMEOUT, sibling_task)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        sibling_result.map_err(io::Error::other)?;
        drop(sibling_server_send);
        assert_eq!(body_budget.stream_bytes(), b"final".len());
        assert_eq!(body_budget.connection_bytes(), b"final".len());
        let retained_snapshot = ledger.snapshot();
        assert_eq!(retained_snapshot.body_bytes, b"final".len());
        assert_eq!(retained_snapshot.reservations, 1);
        drop(retained);
        drop(body_lease);
        drop(reservation_lease);
        assert_eq!(body_budget.stream_bytes(), 0);
        assert_eq!(body_budget.connection_bytes(), 0);
        let cancelled_snapshot = ledger.snapshot();
        assert!(
            cancelled_snapshot.is_baseline(),
            "resources remained after cancellation: {cancelled_snapshot}"
        );
        assert!(
            !stage_path.exists(),
            "cancelled private stage was not removed"
        );
        assert!(
            !published_path.exists(),
            "partial cache object was published"
        );

        // The same authenticated carrier now uploads only half of a declared
        // object. The server verifies into its own private on-disk stage and
        // is stopped at a real partial write before the request is reset.
        let upload_deadline = Instant::now() + CASE_TIMEOUT;
        let (mut upload_send, upload_recv) =
            C::open(&client, "/cache-upload-cancel".to_owned(), upload_deadline)
                .await
                .map_err(io::Error::other)?;
        let upload_stream_lease = ledger
            .hold(ResourceKind::Streams, 1)
            .map_err(io::Error::other)?;
        let upload_stream = C::accept(C::server(&mut fixture), upload_deadline)
            .await
            .map_err(io::Error::other)?;
        let (_upload_server_send, upload_server_recv) = C::split_server(upload_stream);
        let (upload_writer, upload_reader) = duplex(OBJECT_BYTES);
        let upload_pump_ledger = ledger.clone();
        let upload_pump = tokio::spawn(pump_request::<C>(
            upload_server_recv,
            upload_writer,
            upload_pump_ledger,
            upload_deadline,
        ));
        let upload_stage = PrivateStage::new(directory.path(), &ledger)?;
        let upload_stage_path = upload_stage.path.clone();
        let upload_published_path = directory
            .path()
            .join(format!("upload-published-{repetition}"));
        let (upload_stage, upload_entered, upload_released) =
            GatedStage::new(upload_stage, STAGE_PREFIX_BYTES, upload_stage_blocked);
        let upload_expected = vec![b'u'; OBJECT_BYTES];
        let upload_verify_ledger = ledger.clone();
        let upload_verify_publish_path = upload_published_path.clone();
        let upload_verify = tokio::spawn(async move {
            let _task = upload_verify_ledger
                .hold(ResourceKind::Tasks, 1)
                .expect("task counter has room");
            let verified = verify_to_stage(
                upload_reader,
                upload_stage,
                Exact(Vec::new(), upload_expected),
                OBJECT_BYTES as u64,
                OBJECT_BYTES as u64,
                upload_deadline,
            )
            .await?;
            verified
                .into_inner()
                .stage
                .publish(&upload_verify_publish_path)?;
            Ok::<(), mesh_cache_distributed::stream::VerifyError>(())
        });
        let upload_chunk = Bytes::from(vec![b'u'; STAGE_PREFIX_BYTES]);
        C::send_request_chunk(&mut upload_send, upload_chunk.clone(), upload_deadline)
            .await
            .map_err(io::Error::other)?;
        C::send_request_chunk(&mut upload_send, upload_chunk, upload_deadline)
            .await
            .map_err(io::Error::other)?;
        timeout(CASE_TIMEOUT, upload_entered).await??;
        timeout(CASE_TIMEOUT, upload_released)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        let upload_snapshot = ledger.snapshot();
        assert_eq!(upload_snapshot.streams, 1);
        assert_eq!(upload_snapshot.staging_files, 1);
        assert_eq!(upload_snapshot.body_bytes, OBJECT_BYTES);
        assert_eq!(upload_snapshot.reservations, 1);
        assert_eq!(
            tokio::fs::metadata(&upload_stage_path).await?.len(),
            STAGE_PREFIX_BYTES as u64,
            "upload stage must hold a real private prefix at cancellation"
        );

        C::cancel_request(&mut upload_send);
        release_step(upload_cancelled, "stream_reset")
            .await
            .map_err(io::Error::other)?;
        upload_verify.abort();
        assert!(upload_verify.await.unwrap_err().is_cancelled());
        match timeout(CASE_TIMEOUT, upload_pump).await {
            Ok(Ok(Err(error))) if C::is_cancelled(&error) => {}
            Ok(Ok(Err(error))) => {
                return Err(format!("upload ended without a typed reset: {error}").into());
            }
            Ok(Ok(Ok(()))) => return Err("partial upload ended cleanly".into()),
            Ok(Err(error)) => return Err(error.into()),
            Err(_) => return Err("cancelled upload receiver did not stop".into()),
        }
        release_step(upload_server_reset, "reset_observed")
            .await
            .map_err(io::Error::other)?;
        drop(upload_send);
        drop(upload_recv);
        drop(_upload_server_send);
        drop(upload_stream_lease);
        let upload_cancelled_snapshot = ledger.snapshot();
        assert!(
            upload_cancelled_snapshot.is_baseline(),
            "upload cancellation retained resources: {upload_cancelled_snapshot}"
        );
        assert!(!upload_stage_path.exists(), "upload stage survived reset");
        assert!(
            !upload_published_path.exists(),
            "partial upload was published"
        );

        // Race two authenticated cache peers. The slow response writes a
        // real private prefix and blocks at its stage boundary. The fast
        // response verifies and wins; get_from_peers must drop the slow stage
        // and reset only that peer stream.
        let mut slow_fixture = C::connect(&pki).await.map_err(io::Error::other)?;
        let mut fast_fixture = C::connect(&pki).await.map_err(io::Error::other)?;
        let slow_client = C::client(&slow_fixture);
        let fast_client = C::client(&fast_fixture);
        let (winner_tx, winner_rx) = oneshot::channel();
        let (fast_done_tx, fast_done_rx) = oneshot::channel();
        let slow_deadline = Instant::now() + CASE_TIMEOUT;
        let slow_server = tokio::spawn(async move {
            let result = async {
                let stream = C::accept(C::server(&mut slow_fixture), slow_deadline).await?;
                let (mut send, mut recv) = C::split_server(stream);
                require_empty_request::<C>(&mut recv, slow_deadline).await?;
                C::send_response(&mut send, slow_deadline).await?;
                C::send_chunk(
                    &mut send,
                    Bytes::from(vec![b's'; STAGE_PREFIX_BYTES]),
                    slow_deadline,
                )
                .await?;
                release_step(spec_slow_prefix, "prefix_sent").await?;
                C::send_chunk(
                    &mut send,
                    Bytes::from(vec![b's'; STAGE_PREFIX_BYTES]),
                    slow_deadline,
                )
                .await?;
                winner_rx
                    .await
                    .map_err(|error| format!("speculative winner signal dropped: {error}"))?;
                let reset = C::observe_response_reset(&mut send, slow_deadline).await;
                match reset {
                    Ok(()) => {
                        return Err(
                            "cancelled speculative loser still accepted response bytes".into()
                        );
                    }
                    Err(error) if C::is_cancelled(&error) => {}
                    Err(error) => {
                        return Err(format!(
                            "speculative loser ended for a reason other than stream reset: {error}"
                        ));
                    }
                }
                release_step(spec_slow_reset, "reset_observed").await
            }
            .await;
            C::shutdown(slow_fixture).await;
            result
        });
        let fast_deadline = Instant::now() + CASE_TIMEOUT;
        let fast_server = tokio::spawn(async move {
            let result = async {
                let stream = C::accept(C::server(&mut fast_fixture), fast_deadline).await?;
                let (mut send, mut recv) = C::split_server(stream);
                require_empty_request::<C>(&mut recv, fast_deadline).await?;
                C::send_response(&mut send, fast_deadline).await?;
                for _ in 0..OBJECT_BYTES / STAGE_PREFIX_BYTES {
                    C::send_chunk(
                        &mut send,
                        Bytes::from(vec![b's'; STAGE_PREFIX_BYTES]),
                        fast_deadline,
                    )
                    .await?;
                }
                C::finish_response(&mut send, fast_deadline).await?;
                release_step(spec_fast_complete, "response_finished").await?;
                fast_done_rx
                    .await
                    .map_err(|error| format!("speculative fast completion signal dropped: {error}"))
            }
            .await;
            C::shutdown(fast_fixture).await;
            result
        });

        let (stage_notify_tx, stage_notify_rx) = oneshot::channel();
        let (stage_paths_tx, mut stage_paths_rx) = mpsc::unbounded_channel();
        let lookup_ledger = ledger.clone();
        let stage_directory = directory.path().to_path_buf();
        let mut slow_stage_participant = Some(spec_slow_stage);
        let mut stage_notify = Some(stage_notify_tx);
        let lookup_deadline = Instant::now() + CASE_TIMEOUT;
        let lookup = tokio::spawn(async move {
            let _task = lookup_ledger
                .hold(ResourceKind::Tasks, 1)
                .expect("lookup task counter has room");
            get_from_peers(
                [0usize, 1],
                ReadLimits {
                    deadline: lookup_deadline,
                    hedge_after: Duration::from_millis(20),
                    max_attempts: 2,
                },
                |peer| {
                    let client = if peer == 0 {
                        slow_client.clone()
                    } else {
                        fast_client.clone()
                    };
                    let stage = PrivateStage::new(&stage_directory, &lookup_ledger)
                        .expect("create speculative private stage");
                    stage_paths_tx
                        .send(stage.path.clone())
                        .expect("stage path receiver is live");
                    let stage = if peer == 0 {
                        let (stage, _entered, _released) = GatedStage::new(
                            stage,
                            STAGE_PREFIX_BYTES,
                            slow_stage_participant
                                .take()
                                .expect("slow attempt starts once"),
                        );
                        stage.notify_on_block(
                            stage_notify
                                .take()
                                .expect("slow stage notification is present"),
                        )
                    } else {
                        GatedStage::open(stage)
                    };
                    fetch_speculative::<C>(
                        client,
                        format!("/speculative-peer-{peer}"),
                        stage,
                        lookup_ledger.clone(),
                        lookup_deadline,
                    )
                },
                |verified| verified.bytes_written() == OBJECT_BYTES as u64,
                |_| {},
            )
            .await
        });

        timeout(CASE_TIMEOUT, stage_notify_rx).await??;
        let speculative_stage_snapshot = ledger.snapshot();
        assert_eq!(speculative_stage_snapshot.staging_files, 1);
        assert_eq!(speculative_stage_snapshot.body_bytes, OBJECT_BYTES);
        assert_eq!(speculative_stage_snapshot.reservations, 1);
        let winner = timeout(CASE_TIMEOUT, lookup)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("speculative cache read missed"))?;
        assert_eq!(winner.bytes_written(), OBJECT_BYTES as u64);
        let _ = winner_tx.send(());
        let _ = fast_done_tx.send(());
        let slow_result = timeout(CASE_TIMEOUT, slow_server)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        slow_result.map_err(io::Error::other)?;
        let fast_result = timeout(CASE_TIMEOUT, fast_server)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        fast_result.map_err(io::Error::other)?;
        let slow_stage_path = timeout(CASE_TIMEOUT, stage_paths_rx.recv())
            .await
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("slow stage path was not reported"))?;
        let fast_stage_path = timeout(CASE_TIMEOUT, stage_paths_rx.recv())
            .await
            .map_err(io::Error::other)?
            .ok_or_else(|| io::Error::other("fast stage path was not reported"))?;
        let speculative_winner_snapshot = timeout(CASE_TIMEOUT, async {
            loop {
                let snapshot = ledger.snapshot();
                if snapshot.streams == 0
                    && snapshot.queued_sends == 0
                    && snapshot.tasks == 0
                    && snapshot.staging_files == 1
                    && snapshot.body_bytes == OBJECT_BYTES
                    && snapshot.reservations == 1
                {
                    break snapshot;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .map_err(io::Error::other)?;
        assert!(
            !slow_stage_path.exists(),
            "cancelled speculative stage survived"
        );
        assert!(
            fast_stage_path.exists(),
            "verified winning stage disappeared early"
        );
        assert_eq!(
            tokio::fs::metadata(&fast_stage_path).await?.len(),
            OBJECT_BYTES as u64
        );
        assert_eq!(
            tokio::fs::read(&fast_stage_path).await?,
            vec![b's'; OBJECT_BYTES],
            "the speculative winner's private stage does not contain verified bytes"
        );
        assert_eq!(speculative_winner_snapshot.streams, 0);
        assert_eq!(speculative_winner_snapshot.queued_sends, 0);
        assert_eq!(speculative_winner_snapshot.tasks, 0);
        assert_eq!(speculative_winner_snapshot.staging_files, 1);
        assert_eq!(speculative_winner_snapshot.body_bytes, OBJECT_BYTES);
        assert_eq!(speculative_winner_snapshot.reservations, 1);
        let speculative_winner_stage = winner.into_inner();
        let speculative_published_path = directory
            .path()
            .join(format!("speculative-published-{repetition}"));
        speculative_winner_stage
            .stage
            .publish(&speculative_published_path)?;
        assert_eq!(
            tokio::fs::read(&speculative_published_path).await?,
            vec![b's'; OBJECT_BYTES],
            "only the verified speculative winner may be published"
        );
        let speculative_final_snapshot = ledger.snapshot();
        assert!(speculative_final_snapshot.is_baseline());
        std::fs::remove_file(speculative_published_path)?;

        let (cancel_bytes_before_block, flow_cancel_saturated, flow_cancel_final) =
            qualify_flow_control_saturation::<C>(
                &client,
                C::server(&mut fixture),
                &ledger,
                flow_cancel_blocked,
                FlowRecovery::Cancel(flow_cancel),
                flow_cancelled,
            )
            .await?;
        let (flow_bytes_before_block, flow_saturated_snapshot, flow_recovered_snapshot) =
            qualify_flow_control_saturation::<C>(
                &client,
                C::server(&mut fixture),
                &ledger,
                flow_blocked,
                FlowRecovery::Drain(flow_credit),
                flow_resumed,
            )
            .await?;
        println!(
            "flow-control-saturation carrier={} window_bytes={} bytes_before_cancel={cancel_bytes_before_block} bytes_before_drain={flow_bytes_before_block}",
            C::NAME,
            C::FLOW_CONTROL_WINDOW_BYTES
        );
        let final_snapshot = ledger.snapshot();
        assert!(final_snapshot.is_baseline());
        assert_eq!(
            std::fs::read_dir(directory.path())?.count(),
            0,
            "a private stage survived cancellation"
        );

        let observed = timeout(BARRIER_TIMEOUT, controller)
            .await
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?
            .map_err(io::Error::other)?;
        let mut evidence =
            CancellationEvidence::new("cache_transfer_cancel", C::NAME, observed.clone())
                .map_err(io::Error::other)?;
        evidence
            .checkpoint("baseline", baseline)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("queued", queued_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("sibling_queued", sibling_queued_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("stage_write", stage_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("cancelled", cancelled_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("upload_stage_write", upload_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("upload_cancelled", upload_cancelled_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("speculative_slow_stage", speculative_stage_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("speculative_winner", speculative_winner_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("speculative_final", speculative_final_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("retained_final", retained_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("flow_control_cancel_saturated", flow_cancel_saturated)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("flow_control_cancel_final", flow_cancel_final)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("flow_control_saturated", flow_saturated_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("flow_control_recovered", flow_recovered_snapshot)
            .map_err(io::Error::other)?;
        evidence
            .checkpoint("final", final_snapshot)
            .map_err(io::Error::other)?;
        assert_eq!(observed.steps().len(), 20);
        println!("cancellation-evidence={:?}", evidence.fields().unwrap());
    }

    C::shutdown(fixture).await;
    Ok(())
}

async fn run_reference_peer_case<C: Carrier>() -> TestResult {
    let pki = Pki::new();
    let mut fixture = C::connect(&pki).await.map_err(io::Error::other)?;
    let client = C::client(&fixture);
    let ledger = ResourceLedger::default();
    let directory = tempfile::tempdir()?;
    let stage_directory = directory.path().join("reference-stages");
    std::fs::create_dir(&stage_directory)?;

    let disk = Arc::new(
        DiskStore::open(DiskStoreConfig::new(
            directory.path().join("reference-disk"),
            Arc::new(TierBudget::new(1024 * 1024, 8)),
            Arc::new(TierBudget::new(1024 * 1024, 8)),
        ))
        .await
        .map_err(io::Error::other)?,
    );
    let (stage_paths, mut stage_path_rx) = mpsc::unbounded_channel();
    let cancel_stage_entered = Arc::new(Notify::new());
    let store = Arc::new(DiskReferenceStore {
        disk: Arc::clone(&disk),
        stage_directory,
        ledger: ledger.clone(),
        stage_paths,
        cancel_stage_entered: Arc::clone(&cancel_stage_entered),
        commits: AtomicUsize::new(0),
        opens: AtomicUsize::new(0),
    });
    let stage_limit = 2 * LARGE_REFERENCE_BYTES;
    let stage_budget = Arc::new(TierBudget::new(stage_limit, 4));
    let backend = Arc::new(InMemoryBackend::new(8).map_err(io::Error::other)?);
    let coordinator = Arc::new(
        ReferenceCoordinator::new(
            backend,
            format!("joined-reference-{}", C::NAME),
            Arc::clone(&stage_budget),
            ReferenceConfig {
                max_object_bytes: (2 * LARGE_REFERENCE_BYTES) as u64,
                lease_ttl: Duration::from_millis(250),
                renew_every: Duration::from_millis(50),
                ..ReferenceConfig::default()
            },
        )
        .map_err(io::Error::other)?,
    );

    let expected = Bytes::from(
        (0..LARGE_REFERENCE_BYTES)
            .map(|index| ((index.wrapping_mul(31).wrapping_add(7)) % 251) as u8)
            .collect::<Vec<_>>(),
    );
    let mut corrupt = expected.to_vec();
    corrupt[17] ^= 1;
    let deadline = Instant::now() + CASE_TIMEOUT;
    let corrupt_fill = spawn_reference_fill::<C>(
        Arc::clone(&coordinator),
        Arc::clone(&store),
        client.clone(),
        ledger.clone(),
        Bytes::from_static(REFERENCE_KEY),
        Bytes::from_static(REFERENCE_VERSION),
        expected.clone(),
        "/reference-corrupt",
        deadline,
    );
    send_reference_response::<C>(C::server(&mut fixture), Bytes::from(corrupt), deadline)
        .await
        .map_err(io::Error::other)?;
    let corrupt_result = corrupt_fill.await.map_err(io::Error::other)?;
    assert!(matches!(
        corrupt_result,
        Err(ReferenceError::Verify(VerifyError::Rejected))
    ));
    let corrupt_stage_path = stage_path_rx
        .recv()
        .await
        .ok_or_else(|| io::Error::other("corrupt candidate stage was not reported"))?;
    assert!(
        !corrupt_stage_path.exists(),
        "rejected candidate left a private stage"
    );
    assert_eq!(store.commits.load(Ordering::Acquire), 0);
    assert_eq!(stage_budget.available_bytes(), stage_limit);
    let reference = store.reference_for(REFERENCE_KEY, REFERENCE_VERSION)?;
    assert!(
        disk.get(&DiskReferenceStore::reference_key(&reference))
            .await
            .map_err(io::Error::other)?
            .is_none(),
        "corrupt candidate reached the committed disk tier"
    );

    let deadline = Instant::now() + CASE_TIMEOUT;
    let winner_fill = spawn_reference_fill::<C>(
        Arc::clone(&coordinator),
        Arc::clone(&store),
        client.clone(),
        ledger.clone(),
        Bytes::from_static(REFERENCE_KEY),
        Bytes::from_static(REFERENCE_VERSION),
        expected.clone(),
        "/reference-verified",
        deadline,
    );
    send_reference_response::<C>(C::server(&mut fixture), expected.clone(), deadline)
        .await
        .map_err(io::Error::other)?;
    let winner = winner_fill
        .await
        .map_err(io::Error::other)?
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("verified reference winner returned a miss"))?;
    let winner_stage_path = stage_path_rx
        .recv()
        .await
        .ok_or_else(|| io::Error::other("winner stage was not reported"))?;
    assert_eq!(winner.bytes_written(), LARGE_REFERENCE_BYTES as u64);
    assert!(winner_stage_path.exists());
    assert_eq!(
        tokio::fs::read(&winner_stage_path).await?,
        expected,
        "the verified disk stage does not contain the peer bytes"
    );
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    assert_eq!(
        stage_budget.available_bytes(),
        stage_limit - LARGE_REFERENCE_BYTES
    );
    drop(winner);
    assert!(
        !winner_stage_path.exists(),
        "winning private stage survived drop"
    );
    assert_eq!(stage_budget.available_bytes(), stage_limit);

    let source_calls = Arc::new(AtomicUsize::new(0));
    let source_calls_for_follower = Arc::clone(&source_calls);
    let follower = coordinator
        .get_or_fill(
            store.as_ref(),
            REFERENCE_KEY,
            REFERENCE_VERSION,
            LARGE_REFERENCE_BYTES as u64,
            Duration::from_secs(10),
            Instant::now() + CASE_TIMEOUT,
            || ReferenceDigestVerifier::new(&expected),
            move || {
                source_calls_for_follower.fetch_add(1, Ordering::AcqRel);
                async { Ok::<Option<ReferenceReader>, io::Error>(None) }
            },
        )
        .await
        .map_err(io::Error::other)?
        .ok_or_else(|| io::Error::other("published reference follower returned a miss"))?;
    let follower_stage_path = stage_path_rx
        .recv()
        .await
        .ok_or_else(|| io::Error::other("follower stage was not reported"))?;
    assert_eq!(source_calls.load(Ordering::Acquire), 0);
    assert_eq!(store.opens.load(Ordering::Acquire), 1);
    assert_eq!(follower.bytes_written(), LARGE_REFERENCE_BYTES as u64);
    assert_eq!(tokio::fs::read(&follower_stage_path).await?, expected);
    assert_eq!(
        stage_budget.available_bytes(),
        stage_limit - LARGE_REFERENCE_BYTES
    );
    drop(follower);
    assert!(
        !follower_stage_path.exists(),
        "follower private stage survived drop"
    );
    assert_eq!(stage_budget.available_bytes(), stage_limit);

    let cancel_key = Bytes::from_static(CANCELLED_REFERENCE_KEY);
    let deadline = Instant::now() + CASE_TIMEOUT;
    let cancel_fill = spawn_reference_fill::<C>(
        Arc::clone(&coordinator),
        Arc::clone(&store),
        client,
        ledger.clone(),
        cancel_key.clone(),
        Bytes::from_static(REFERENCE_VERSION),
        expected.clone(),
        "/reference-cancelled",
        deadline,
    );
    let stream = C::accept(C::server(&mut fixture), deadline)
        .await
        .map_err(io::Error::other)?;
    let (mut send, mut recv) = C::split_server(stream);
    require_empty_request::<C>(&mut recv, deadline)
        .await
        .map_err(io::Error::other)?;
    C::send_response(&mut send, deadline)
        .await
        .map_err(io::Error::other)?;
    C::send_chunk(
        &mut send,
        Bytes::from(vec![b'p'; REFERENCE_PREFIX_BYTES]),
        deadline,
    )
    .await
    .map_err(io::Error::other)?;
    C::send_chunk(&mut send, Bytes::from_static(b"x"), deadline)
        .await
        .map_err(io::Error::other)?;
    tokio::time::timeout(CASE_TIMEOUT, cancel_stage_entered.notified())
        .await
        .map_err(io::Error::other)?;
    let cancelled_stage_path = stage_path_rx
        .recv()
        .await
        .ok_or_else(|| io::Error::other("cancelled stage was not reported"))?;
    assert!(cancelled_stage_path.exists());
    assert_eq!(
        tokio::fs::metadata(&cancelled_stage_path).await?.len(),
        REFERENCE_PREFIX_BYTES as u64
    );
    assert_eq!(
        stage_budget.available_bytes(),
        stage_limit - LARGE_REFERENCE_BYTES
    );
    let partial_snapshot = ledger.snapshot();
    assert_eq!(partial_snapshot.staging_files, 1);
    assert_eq!(partial_snapshot.body_bytes, LARGE_REFERENCE_BYTES);
    assert_eq!(partial_snapshot.reservations, 1);

    cancel_fill.abort();
    let cancelled_result = cancel_fill.await;
    assert!(matches!(cancelled_result, Err(error) if error.is_cancelled()));
    let reset = C::observe_response_reset(&mut send, Instant::now() + CASE_TIMEOUT)
        .await
        .expect_err("cancelled reference transfer must reset its peer stream");
    assert!(
        C::is_cancelled(&reset),
        "unexpected reference reset: {reset}"
    );
    tokio::time::timeout(CASE_TIMEOUT, async {
        while !ledger.snapshot().is_baseline() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .map_err(io::Error::other)?;
    assert!(
        !cancelled_stage_path.exists(),
        "cancelled private stage survived"
    );
    assert_eq!(stage_budget.available_bytes(), stage_limit);
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    let cancelled_reference = store.reference_for(CANCELLED_REFERENCE_KEY, REFERENCE_VERSION)?;
    assert!(
        disk.get(&DiskReferenceStore::reference_key(&cancelled_reference))
            .await
            .map_err(io::Error::other)?
            .is_none(),
        "cancelled partial stage reached the committed disk tier"
    );

    tokio::time::sleep(Duration::from_millis(350)).await;
    let absent_source_calls = Arc::new(AtomicUsize::new(0));
    let absent_source_calls_for_fill = Arc::clone(&absent_source_calls);
    let absent = coordinator
        .get_or_fill(
            store.as_ref(),
            &cancel_key,
            REFERENCE_VERSION,
            LARGE_REFERENCE_BYTES as u64,
            Duration::from_secs(10),
            Instant::now() + CASE_TIMEOUT,
            || ReferenceDigestVerifier::new(&expected),
            move || {
                absent_source_calls_for_fill.fetch_add(1, Ordering::AcqRel);
                async { Ok::<Option<ReferenceReader>, io::Error>(None) }
            },
        )
        .await
        .map_err(io::Error::other)?;
    assert!(
        absent.is_none(),
        "cancelled leader published a stale reference"
    );
    assert_eq!(absent_source_calls.load(Ordering::Acquire), 1);
    assert_eq!(store.commits.load(Ordering::Acquire), 1);
    assert_eq!(stage_budget.available_bytes(), stage_limit);

    drop(store);
    Arc::try_unwrap(disk)
        .map_err(|_| io::Error::other("reference disk store still has a live owner"))?
        .close()
        .await
        .map_err(io::Error::other)?;
    C::shutdown(fixture).await;
    Ok(())
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn http2_cache_transfer_cancellation_qualification() -> TestResult {
    run_case::<Http2>().await
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_cache_transfer_cancellation_qualification() -> TestResult {
    run_case::<Http3>().await
}

#[cfg(feature = "http2")]
#[tokio::test]
async fn http2_large_reference_peer_disk_qualification() -> TestResult {
    run_reference_peer_case::<Http2>().await
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_large_reference_peer_disk_qualification() -> TestResult {
    run_reference_peer_case::<Http3>().await
}
