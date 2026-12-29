//! Run an authenticated, bounded HTTP/2 exchange over an ephemeral loopback socket.

use bytes::Bytes;
use http::{Method, Request, Response, StatusCode};
use mesh_transport::http2::{self, ClientTls, Limits, PeerIdentity, ServerTls};
use rcgen::{
    BasicConstraints, Certificate, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair,
};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    server::WebPkiClientVerifier,
};
use std::{
    error::Error,
    future::poll_fn,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::oneshot,
    task::JoinSet,
    time::{Instant, timeout_at},
};

const SERVER_NAME: &str = "peer.example.test";
const MAX_BODY_BYTES: usize = 16 * 1024;

struct Pki {
    root: Certificate,
    server: Certificate,
    server_key: KeyPair,
    client: Certificate,
    client_key: KeyPair,
}

impl Pki {
    fn new() -> Self {
        let root_key = KeyPair::generate().expect("ephemeral root key");
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params
            .self_signed(&root_key)
            .expect("ephemeral root certificate");
        let issuer = rcgen::Issuer::from_params(&root_params, root_key);
        let issue = |name: &str, usage| {
            let key = KeyPair::generate().expect("ephemeral leaf key");
            let mut params = CertificateParams::new(vec![name.to_owned()]).expect("leaf params");
            params.extended_key_usages = vec![usage];
            let certificate = params.signed_by(&key, &issuer).expect("leaf certificate");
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
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(self.root.der().clone())
            .expect("client trust root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier =
            WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), provider.clone())
                .build()
                .expect("required client-certificate verifier");
        ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_client_cert_verifier(verifier)
            .with_single_cert(vec![self.server.der().clone()], key_der(&self.server_key))
            .expect("server certificate and key")
    }

    fn client_config(&self) -> ClientConfig {
        let mut server_roots = RootCertStore::empty();
        server_roots
            .add(self.root.der().clone())
            .expect("server trust root");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_root_certificates(server_roots)
            .with_client_auth_cert(vec![self.client.der().clone()], key_der(&self.client_key))
            .expect("client certificate and key")
    }
}

fn key_der(key: &KeyPair) -> PrivateKeyDer<'static> {
    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()))
}

fn server_name() -> ServerName<'static> {
    ServerName::try_from(SERVER_NAME.to_owned()).expect("valid server name")
}

fn limits() -> Limits {
    Limits {
        max_concurrent_streams: 8,
        max_header_list_bytes: 8 * 1024,
        stream_window_bytes: 16 * 1024,
        connection_window_bytes: 64 * 1024,
        max_send_buffer_bytes: 16 * 1024,
        max_chunk_bytes: 4 * 1024,
        stream_idle_timeout: Duration::from_secs(2),
    }
}

async fn serve(
    listener: TcpListener,
    server_config: ServerConfig,
    expected_client: PeerIdentity,
    limits: Limits,
    applied: Arc<AtomicUsize>,
    write: oneshot::Sender<()>,
) -> Result<impl Send, Box<dyn Error + Send + Sync>> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let (socket, _) = timeout_at(deadline, listener.accept()).await??;
    let (tls_identity, tls) = ServerTls::new(Arc::new(server_config))
        .accept(socket, deadline)
        .await?;
    let mut connection = http2::server_handshake(tls, tls_identity, limits, deadline).await?;
    let mut write = Some(write);
    let mut tasks = JoinSet::new();
    let mut completed = 0;
    while completed < 2 {
        tokio::select! {
            result = tasks.join_next(), if !tasks.is_empty() => {
                result.expect("a serving task")??;
                completed += 1;
            }
            pending = timeout_at(deadline, connection.accept()) => {
                let pending = pending?.map_err(|error| std::io::Error::other(format!("accepting HTTP/2 request: {error}")))?.ok_or_else(|| std::io::Error::other("HTTP/2 closed before both requests finished"))?;
                // The caller owns this identity policy. Refuse before exposing the body.
                if pending.peer_identity().leaf() != expected_client.leaf()
                    || pending.request().method() != Method::POST
                {
                    pending.refuse();
                    continue;
                }
                let write = match pending.request().uri().path() {
                    "/echo" => None,
                    "/write" if write.is_some() => write.take(),
                    _ => {
                        pending.refuse();
                        continue;
                    }
                };
                let (_, stream) = pending.admit();
                let applied = Arc::clone(&applied);
                tasks.spawn(serve_request(stream, write, applied, deadline));
            }
        }
    }

    // Return the connection so the caller can stop its driver before either
    // endpoint closes. Both handlers and the cancelled stream are accounted for.
    Ok(connection)
}

async fn serve_request(
    stream: http2::Http2ServerStream,
    write: Option<oneshot::Sender<()>>,
    applied: Arc<AtomicUsize>,
    deadline: Instant,
) -> Result<(), Box<dyn Error + Send + Sync>> {
    let (mut send, mut recv) = stream.split();
    let mut body = Vec::with_capacity(MAX_BODY_BYTES);
    while let Some(chunk) = recv.recv_chunk_until(deadline).await? {
        if body.len().saturating_add(chunk.len()) > MAX_BODY_BYTES {
            send.cancel();
            return Err(std::io::Error::other("synthetic request exceeds body limit").into());
        }
        body.extend_from_slice(&chunk);
    }
    if let Some(seen) = write {
        assert_eq!(body, b"synthetic write");
        applied.fetch_add(1, Ordering::Relaxed);
        seen.send(())
            .map_err(|()| std::io::Error::other("write caller closed"))?;
        let reset = timeout_at(deadline, poll_fn(|cx| send.poll_reset(cx))).await?;
        if !matches!(reset, http2::Error::Cancelled) {
            return Err(reset.into());
        }
        return Ok(());
    }

    assert_eq!(body, b"synthetic request");
    send.send_response(Response::builder().status(StatusCode::OK).body(())?)
        .await?;
    send.send_chunk(Bytes::from_static(b"synthetic response"))
        .await?;
    send.finish().await?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    let pki = Pki::new();
    let expected_client =
        PeerIdentity::try_from_verified_certificates(&[pki.client.der().clone()])?;
    let expected_server = pki.server.der().clone();
    let limits = limits();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let address: SocketAddr = listener.local_addr()?;
    let (write_seen, write_seen_rx) = oneshot::channel();
    let applied = Arc::new(AtomicUsize::new(0));
    let server_task = tokio::spawn(serve(
        listener,
        pki.server_config(),
        expected_client,
        limits,
        Arc::clone(&applied),
        write_seen,
    ));

    let deadline = Instant::now() + Duration::from_secs(5);
    let socket = timeout_at(deadline, TcpStream::connect(address)).await??;
    let (verified_server, tls) = ClientTls::new(Arc::new(pki.client_config()), server_name())
        .connect(socket, deadline)
        .await?;
    assert_eq!(verified_server.leaf(), &expected_server);
    let handshake = http2::client_handshake(tls, verified_server, limits, deadline).await?;
    let client = handshake.client;
    let driver = tokio::spawn(handshake.driver);

    timeout_at(deadline, async {
        let mut echo = client
            .open(Request::builder().method("POST").uri("/echo").body(())?)
            .await?;
        echo.send_chunk(Bytes::from_static(b"synthetic request"))
            .await?;
        echo.finish().await?;
        let response = echo.recv_response().await?;
        assert_eq!(response.status(), StatusCode::OK);
        let mut response_body = Vec::new();
        while let Some(chunk) = echo.recv_chunk_until(deadline).await? {
            response_body.extend_from_slice(&chunk);
        }
        assert_eq!(response_body, b"synthetic response");
        Ok::<(), Box<dyn Error + Send + Sync>>(())
    })
    .await?
    .map_err(|error| std::io::Error::other(format!("exchanging HTTP/2 echo: {error}")))?;

    // The service records this write before the response is reset. A caller
    // cannot infer that the write was unapplied, so this example never retries it.
    let mut uncertain = timeout_at(deadline, async {
        let mut uncertain = client
            .open(Request::builder().method("POST").uri("/write").body(())?)
            .await?;
        uncertain
            .send_chunk(Bytes::from_static(b"synthetic write"))
            .await?;
        uncertain.finish().await?;
        timeout_at(deadline, write_seen_rx).await??;
        Ok::<_, Box<dyn Error + Send + Sync>>(uncertain)
    })
    .await?
    .map_err(|error| std::io::Error::other(format!("sending HTTP/2 write: {error}")))?;
    uncertain.cancel();
    assert_eq!(applied.load(Ordering::Relaxed), 1);

    drop(uncertain);
    let server_connection = timeout_at(deadline, server_task).await???;
    driver.abort();
    match timeout_at(deadline, driver).await? {
        Err(error) if error.is_cancelled() => {}
        result => result??,
    }
    drop(client);
    drop(server_connection);

    println!("HTTP/2 mTLS: caller_policy=accepted echo=synthetic response=bounded");
    println!("cancelled write: server_applied=1 client_outcome=unknown automatic_replay=0");
    Ok(())
}
