//! The machine's end: takes the app's WebSocket, proves the machine's key,
//! and passes each HTTP/2 request on to a loopback service as HTTP/1.1.  In a
//! product it is part of `tunnel-exit-node`.
//!
//! `terminator LISTEN ORIGIN` prints the SHA-256 of its new certificate.

use std::{io, sync::Arc};

use base64::Engine;
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt, TryStreamExt};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri, header};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{body::Incoming, ext::Protocol, service::service_fn};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::{TokioExecutor, TokioIo, TokioTimer},
};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_tungstenite::tungstenite::Message;
use tokio_util::io::{CopyToBytes, SinkWriter, StreamReader};

type Body = BoxBody<Bytes, hyper::Error>;
type Failure = Box<dyn std::error::Error + Send + Sync>;

const STREAM_WINDOW: u32 = 8 << 20;
const CONNECTION_WINDOW: u32 = 16 << 20;

fn nothing() -> Body {
    Empty::new().map_err(|never| match never {}).boxed()
}

async fn pass_on(
    client: Client<HttpConnector, Body>,
    origin: String,
    mut request: Request<Incoming>,
) -> Result<Response<Body>, Failure> {
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |path| path.as_str());
    let uri: Uri = format!("http://{origin}{path}").parse()?;
    let websocket = request.method() == Method::CONNECT
        && request
            .extensions()
            .get::<Protocol>()
            .is_some_and(|name| name.as_str() == "websocket");
    if !websocket {
        *request.uri_mut() = uri;
        *request.version_mut() = http::Version::HTTP_11;
        return Ok(client
            .request(request.map(BodyExt::boxed))
            .await?
            .map(BodyExt::boxed));
    }
    let key = base64::engine::general_purpose::STANDARD.encode(
        rcgen::generate_simple_self_signed([])?
            .cert
            .der()
            .get(..16)
            .ok_or("short")?,
    );
    let ask = Request::get(uri)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_VERSION, "13")
        .header(header::SEC_WEBSOCKET_KEY, HeaderValue::try_from(key)?)
        .body(nothing())?;
    let mut answer = client.request(ask).await?;
    if answer.status() != StatusCode::SWITCHING_PROTOCOLS {
        return Ok(Response::builder()
            .status(answer.status())
            .body(nothing())?);
    }
    let there = hyper::upgrade::on(&mut answer);
    let here = hyper::upgrade::on(&mut request);
    tokio::spawn(async move {
        if let Ok((here, there)) = tokio::try_join!(here, there) {
            let _ =
                tokio::io::copy_bidirectional(&mut TokioIo::new(here), &mut TokioIo::new(there))
                    .await;
        }
    });
    Ok(Response::new(nothing()))
}

async fn serve(
    socket: TcpStream,
    tls: TlsAcceptor,
    client: Client<HttpConnector, Body>,
    origin: String,
) -> Result<(), Failure> {
    socket.set_nodelay(true)?;
    let socket = tokio_tungstenite::accept_async(socket).await?;
    let (sink, stream) = socket.split();
    let reader = StreamReader::new(stream.map_err(io::Error::other).try_filter_map(
        async |message| {
            Ok(match message {
                Message::Binary(bytes) => Some(bytes),
                _ => None,
            })
        },
    ));
    let writer = SinkWriter::new(CopyToBytes::new(
        sink.sink_map_err(io::Error::other)
            .with(async |bytes: Bytes| Ok::<_, io::Error>(Message::Binary(bytes))),
    ));
    let io = tokio::io::join(Box::pin(reader), Box::pin(writer));
    let tls = tls.accept(io).await?;
    hyper::server::conn::http2::Builder::new(TokioExecutor::new())
        .timer(TokioTimer::new())
        .initial_stream_window_size(STREAM_WINDOW)
        .initial_connection_window_size(CONNECTION_WINDOW)
        .max_send_buf_size(1 << 20)
        .max_concurrent_streams(256)
        .enable_connect_protocol()
        .serve_connection(
            TokioIo::new(tls),
            service_fn(move |request| pass_on(client.clone(), origin.clone(), request)),
        )
        .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let mut arguments = std::env::args().skip(1);
    let (listen, origin) = (
        arguments.next().ok_or("LISTEN")?,
        arguments.next().ok_or("ORIGIN")?,
    );
    let made = rcgen::generate_simple_self_signed([])?;
    let der = made.cert.der().clone();
    let mut config =
        rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::CryptoProvider {
            kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768],
            ..rustls::crypto::aws_lc_rs::default_provider()
        }))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![der.clone()],
            PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()).into(),
        )?;
    config.alpn_protocols = vec![e2e_core::ALPN.to_vec()];
    let tls = TlsAcceptor::from(Arc::new(config));
    let socket = TcpSocket::new_v4()?;
    // What is in here can no longer be overtaken by a small answer.
    socket.set_send_buffer_size(65_536)?;
    socket.set_reuseaddr(true)?;
    socket.bind(listen.parse()?)?;
    let listener = socket.listen(1024)?;
    println!(
        "{}",
        e2e_core::fingerprint(&der)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    let mut connector = HttpConnector::new();
    connector.set_nodelay(true);
    let client = Client::builder(TokioExecutor::new()).build(connector);
    loop {
        let (socket, _) = listener.accept().await?;
        let (tls, client, origin) = (tls.clone(), client.clone(), origin.clone());
        tokio::spawn(async move {
            if let Err(error) = serve(socket, tls, client, origin).await {
                eprintln!("terminator: {error}");
            }
        });
    }
}
