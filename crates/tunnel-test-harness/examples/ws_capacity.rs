//! Transport-only comparison for one, two and four data WebSockets.
//! Run the release build, optionally with --fingerprint to include the
//! receiver's SHA-256 pass. This uses isolated synthetic loopback peers.
//! No relay, exit, Redis, HTTP requests, ACK/replay logic or rotation runs here.
//! The production session still has one control and one data WebSocket.
#![forbid(unsafe_code)]

use futures_util::{SinkExt, StreamExt};
use http::{StatusCode, header::SEC_WEBSOCKET_PROTOCOL};
use sha2::{Digest, Sha256};
use std::{
    env,
    error::Error,
    net::Ipv4Addr,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::Semaphore,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config, client_async_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        handshake::server::{ErrorResponse, Request as WsRequest, Response as WsResponse},
        protocol::WebSocketConfig,
    },
};
use tunnel_protocol::{DATA_SUBPROTOCOL, Frame, MAX_FRAME_LEN, MAX_PAYLOAD_LEN};
use tunnel_test_harness::FixturePki;
use tunnel_transport::{
    load_direct_device_client_config_from_pem_with_alpn,
    load_direct_device_server_config_from_pem_with_alpn,
};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;
type Socket = WebSocketStream<TlsStream<TcpStream>>;
const SOCKET_COUNTS: [usize; 3] = [1, 2, 4];
const TOTAL_FRAMES: usize = 8192;
const IN_FLIGHT_FRAMES: usize = 4;
const PAYLOAD_BYTES: usize = TOTAL_FRAMES * MAX_PAYLOAD_LEN;
const USAGE: &str =
    "usage: ws_capacity [--fingerprint] [--read-kib 4|8|16|32|64|128] [--sockets 1|2|4]";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Options {
    fingerprint: bool,
    read_buffer_size: usize,
    sockets: Option<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ParseError {
    Help,
    Usage,
}

fn choice(
    value: Option<impl AsRef<str>>,
    allowed: &[usize],
) -> std::result::Result<usize, ParseError> {
    value
        .and_then(|s| s.as_ref().parse().ok())
        .filter(|n| allowed.contains(n))
        .ok_or(ParseError::Usage)
}

fn parse_args(
    args: impl IntoIterator<Item = impl AsRef<str>>,
) -> std::result::Result<Options, ParseError> {
    let mut fingerprint = false;
    let mut read_buffer_size = None;
    let mut sockets = None;
    let mut args = args.into_iter();

    while let Some(argument) = args.next() {
        match argument.as_ref() {
            "--fingerprint" if !fingerprint => fingerprint = true,
            "--help"
                if !fingerprint
                    && read_buffer_size.is_none()
                    && sockets.is_none()
                    && args.next().is_none() =>
            {
                return Err(ParseError::Help);
            }
            "--read-kib" if read_buffer_size.is_none() => {
                read_buffer_size = Some(choice(args.next(), &[4, 8, 16, 32, 64, 128])? * 1024);
            }
            "--sockets" if sockets.is_none() => {
                sockets = Some(choice(args.next(), &SOCKET_COUNTS)?);
            }
            _ => return Err(ParseError::Usage),
        }
    }

    Ok(Options {
        fingerprint,
        read_buffer_size: read_buffer_size.unwrap_or(MAX_FRAME_LEN),
        sockets,
    })
}

fn tls_configs() -> Result<(TlsAcceptor, TlsConnector)> {
    let pki = FixturePki::new()?;
    let server = pki.issue_server("ws-capacity")?;
    let exit = pki.issue_device(Uuid::from_u128(1), Uuid::from_u128(2))?;
    let acceptor = load_direct_device_server_config_from_pem_with_alpn(
        server.certificate_pem.as_bytes(),
        server.private_key_pem.as_bytes(),
        pki.device_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )?;
    let connector = load_direct_device_client_config_from_pem_with_alpn(
        exit.certificate_pem.as_bytes(),
        exit.private_key_pem.as_bytes(),
        pki.server_ca.certificate_pem.as_bytes(),
        &[b"http/1.1"],
    )?;
    Ok((TlsAcceptor::from(acceptor), TlsConnector::from(connector)))
}

#[allow(clippy::result_large_err)]
fn select_data_protocol(
    request: &WsRequest,
    mut response: WsResponse,
) -> std::result::Result<WsResponse, ErrorResponse> {
    let offered = request
        .headers()
        .get(SEC_WEBSOCKET_PROTOCOL)
        .and_then(|value| value.to_str().ok());
    if offered != Some(DATA_SUBPROTOCOL) {
        return Err(http::Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .body(Some("data subprotocol required".to_owned()))
            .expect("static handshake response"));
    }
    response.headers_mut().insert(
        SEC_WEBSOCKET_PROTOCOL,
        http::HeaderValue::from_static(DATA_SUBPROTOCOL),
    );
    Ok(response)
}

fn ws_config(read_buffer_size: usize) -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(read_buffer_size)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * MAX_FRAME_LEN)
        .max_message_size(Some(MAX_FRAME_LEN))
        .max_frame_size(Some(MAX_FRAME_LEN))
        .accept_unmasked_frames(false)
}

async fn socket_pair(
    tls: &(TlsAcceptor, TlsConnector),
    read_buffer_size: usize,
) -> Result<(Socket, Socket)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let client = async {
        let tcp = TcpStream::connect(addr).await?;
        tcp.set_nodelay(true)?;
        let stream = tls.1.connect("localhost".try_into()?, tcp).await?;
        let mut request = "wss://localhost/ws-capacity".into_client_request()?;
        request
            .headers_mut()
            .insert(SEC_WEBSOCKET_PROTOCOL, DATA_SUBPROTOCOL.parse()?);
        let (socket, response) = client_async_with_config(
            request,
            TlsStream::Client(stream),
            Some(ws_config(read_buffer_size)),
        )
        .await
        .map_err(|_| "client upgrade failed")?;
        if response
            .headers()
            .get(SEC_WEBSOCKET_PROTOCOL)
            .and_then(|s| s.to_str().ok())
            != Some(DATA_SUBPROTOCOL)
        {
            return Err("missing data subprotocol".into());
        }
        Result::Ok(socket)
    };
    let server = async {
        let (tcp, _) = listener.accept().await?;
        tcp.set_nodelay(true)?;
        let stream = tls.0.accept(tcp).await?;
        Result::Ok(
            accept_hdr_async_with_config(
                TlsStream::Server(stream),
                select_data_protocol,
                Some(ws_config(read_buffer_size)),
            )
            .await
            .map_err(|_| "server upgrade failed")?,
        )
    };
    tokio::try_join!(server, client)
}

// Reuse the payload across sequences. Keep generation and the reference
// digest out of the timed path. The receiver checks every byte and header.
fn fixture(index: usize) -> Frame {
    let payload: Vec<u8> = (0..MAX_PAYLOAD_LEN)
        .map(|offset| (offset ^ index) as u8)
        .collect();
    Frame::data(1, 1, index as u64 + 1, 1, 0, payload)
}

async fn send_frames(
    mut sender: Socket,
    mut frame: Frame,
    count: usize,
    credit: Arc<Semaphore>,
) -> Result<()> {
    for seq in 1..=count {
        credit.acquire().await?.forget();
        frame.sequence = seq as u64;
        sender.send(Message::binary(frame.encode()?)).await?;
    }
    Ok(())
}

async fn receive_frames(
    mut receiver: Socket,
    mut expected: Frame,
    count: usize,
    credit: Arc<Semaphore>,
    digest: Option<[u8; 32]>,
) -> Result<()> {
    for seq in 1..=count {
        let Some(Message::Binary(encoded)) = receiver.next().await.transpose()? else {
            return Err("expected a binary frame".into());
        };
        let frame = Frame::decode(&encoded)?;
        expected.sequence = seq as u64;
        if frame != expected {
            return Err("incorrect payload or metadata".into());
        }
        if let Some(reference) = digest {
            let observed: [u8; 32] = Sha256::digest(&frame.payload).into();
            if observed != reference {
                return Err("payload fingerprint mismatch".into());
            }
        }
        credit.add_permits(1);
    }
    Ok(())
}

async fn measure(
    tls: &(TlsAcceptor, TlsConnector),
    sockets: usize,
    download: bool,
    fingerprint: bool,
    read_buffer_size: usize,
) -> Result<Duration> {
    let mut pairs = Vec::with_capacity(sockets);
    for i in 0..sockets {
        let (server, client) = socket_pair(tls, read_buffer_size).await?;
        // The exit opens the WebSocket. Its frames towards the relay
        // (HTTP response bodies) are masked. Requests go the other way.
        let (sender, receiver) = if download {
            (client, server)
        } else {
            (server, client)
        };
        let frame = fixture(i);
        let digest = fingerprint.then(|| Sha256::digest(&frame.payload).into());
        pairs.push((sender, receiver, frame.clone(), frame, digest));
    }
    let mut tasks = JoinSet::new();
    let count = TOTAL_FRAMES / sockets;
    let credit = Arc::new(Semaphore::new(IN_FLIGHT_FRAMES));
    let start = Instant::now();
    for (sender, receiver, frame, expected, digest) in pairs {
        tasks.spawn(receive_frames(
            receiver,
            expected,
            count,
            credit.clone(),
            digest,
        ));
        tasks.spawn(send_frames(sender, frame, count, credit.clone()));
    }
    while let Some(result) = tasks.join_next().await {
        result??;
    }
    let elapsed = start.elapsed();
    if credit.available_permits() != IN_FLIGHT_FRAMES {
        return Err("unconsumed frame".into());
    }
    Ok(elapsed)
}

#[tokio::main]
async fn main() -> Result<()> {
    let options = match parse_args(env::args().skip(1)) {
        Ok(options) => options,
        Err(ParseError::Help) => {
            println!("{USAGE}");
            return Ok(());
        }
        Err(ParseError::Usage) => return Err(USAGE.into()),
    };
    let socket_counts = options
        .sockets
        .as_ref()
        .map_or(&SOCKET_COUNTS[..], std::slice::from_ref);
    let tls = tls_configs()?;
    println!(
        "loopback_only=true mtls=ml-dsa-65+hybrid13 frame_bytes={} in_flight_bytes={} fingerprint={} read_buffer_bytes={}",
        MAX_PAYLOAD_LEN,
        IN_FLIGHT_FRAMES * MAX_PAYLOAD_LEN,
        options.fingerprint,
        options.read_buffer_size,
    );
    for download in [false, true] {
        let direction = if download { "download" } else { "upload" };
        for &sockets in socket_counts {
            let elapsed = timeout(
                Duration::from_secs(60),
                measure(
                    &tls,
                    sockets,
                    download,
                    options.fingerprint,
                    options.read_buffer_size,
                ),
            )
            .await??;
            let rate = PAYLOAD_BYTES as f64 / elapsed.as_secs_f64() / 1048576.;
            println!(
                "direction={direction} sockets={sockets} payload_bytes={PAYLOAD_BYTES} frames={TOTAL_FRAMES} elapsed_ms={} payload_mib_per_s={rate:.2} fingerprint={}",
                elapsed.as_millis(),
                options.fingerprint
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_defaults_keep_existing_workload() {
        assert_eq!(
            parse_args(std::iter::empty::<&str>()),
            Ok(Options {
                fingerprint: false,
                read_buffer_size: MAX_FRAME_LEN,
                sockets: None,
            })
        );
    }

    #[test]
    fn parse_composable_options_and_reject_duplicates() {
        assert_eq!(
            parse_args(["--fingerprint", "--read-kib", "64", "--sockets", "2"]),
            Ok(Options {
                fingerprint: true,
                read_buffer_size: 64 * 1024,
                sockets: Some(2),
            })
        );
        for args in [
            &["--sockets", "2", "--sockets", "4"][..],
            &["--read-kib", "8", "--read-kib", "16"],
            &["--fingerprint", "--fingerprint"],
            &["--help", "--help"],
            &["--read-kib", "3"],
            &["--read-kib"],
            &["--sockets", "3"],
            &["--unknown"],
        ] {
            assert_eq!(parse_args(args), Err(ParseError::Usage), "{args:?}");
        }
    }

    #[test]
    fn help_is_supported() {
        assert_eq!(parse_args(["--help"]), Err(ParseError::Help));
    }

    #[test]
    fn equal_total_work_and_unique_streams() {
        for sockets in SOCKET_COUNTS {
            assert_eq!(TOTAL_FRAMES % sockets, 0);
            assert_eq!(
                TOTAL_FRAMES / sockets * sockets * fixture(0).payload.len(),
                PAYLOAD_BYTES
            );
        }
        assert_ne!(fixture(0).stream_id, fixture(1).stream_id);
        assert_ne!(fixture(0).payload, fixture(1).payload);
    }
}
