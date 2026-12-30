//! The service behind every exit: it reads what it is sent and answers with
//! as many bytes as the path's number says. The first eight are how many it
//! received. Fleet calls tag that count with a request number and check the
//! contents of both bodies. Other probes still get the plain count and zeros.

use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

use bytes::{Buf, Bytes, buf::Chain};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::{body::Body, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;
use tunnel_exit_node::http_forward::{HttpExport, HttpHandlerError, HttpHandlerFuture};
use tunnel_http_bridge::{BridgeConfig, ChannelBody, Profile};

use crate::{Arguments, Failure};

/// As Node's server, which T3 Code uses.
const KEEP_ALIVE: Duration = Duration::from_secs(5);
pub(super) const LARGEST: usize = 16 * 1024 * 1024;

static ZEROS: [u8; LARGEST] = [0; LARGEST];
// A fleet can use many worker processes. Allocate a 16 MiB reply in a worker
// only if it actually serves large answers.
static SMALL_REPLY: LazyLock<Bytes> = LazyLock::new(|| payload(64 * 1024));
static LARGE_REPLY: LazyLock<Bytes> = LazyLock::new(|| payload(LARGEST));

pub(super) fn payload(len: usize) -> Bytes {
    (0..=u8::MAX).cycle().take(len).collect()
}

/// A frame can start anywhere in the repeating pattern.
fn valid_upload(data: &[u8], received: u64) -> bool {
    data.iter()
        .enumerate()
        .all(|(i, byte)| *byte == (received as u8).wrapping_add(i as u8))
}

async fn answer<B: Body<Data = Bytes> + Unpin>(
    request: Request<B>,
    route: Option<&str>,
) -> Result<Response<Chain<Bytes, Bytes>>, B::Error> {
    let asked = request.uri().path().trim_start_matches('/').parse();
    let asked: usize = asked.unwrap_or(0).clamp(8, LARGEST);
    let query = request.uri().query().unwrap_or_default();
    let (query, to) = query.split_once("&to=").unwrap_or((query, ""));
    let number = query
        .strip_prefix("fleet=")
        .and_then(|value| value.parse::<u64>().ok());
    let routed = route.is_none_or(|expected| number.is_some() && to == expected);
    let mut body = request.into_body();
    let mut received = 0_u64;
    let mut valid = true;
    while let Some(frame) = body.frame().await {
        if let Some(data) = frame?.data_ref() {
            if number.is_some() {
                valid &= valid_upload(data, received);
            }
            received += data.len() as u64;
        }
    }
    if !valid || !routed {
        let mut response =
            Response::new(Bytes::from_static(b"wrong upload or route").chain(Bytes::new()));
        *response.status_mut() = StatusCode::BAD_REQUEST;
        return Ok(response);
    }
    let count = received ^ number.unwrap_or_default();
    let first = Bytes::copy_from_slice(&count.to_be_bytes());
    let len = asked - first.len();
    let rest = if number.is_none() {
        Bytes::from_static(&ZEROS[..len])
    } else if len <= SMALL_REPLY.len() {
        SMALL_REPLY.slice(..len)
    } else {
        LARGE_REPLY.slice(..len)
    };
    Ok(Response::new(first.chain(rest)))
}

/// Run the same service directly behind an exit's HTTP bridge. Check the
/// device and service the caller intended against the export that ran.
pub(super) fn embedded(profile: Arc<Profile>, route: String) -> HttpExport {
    let route: Arc<str> = route.into();
    HttpExport {
        profile,
        config: BridgeConfig::default().with_handler_in_place(true),
        handler: Arc::new(move |request: Request<ChannelBody>| -> HttpHandlerFuture {
            let route = route.clone();
            Box::pin(async move {
                let response = answer(request, Some(&route))
                    .await
                    .map_err(|_| HttpHandlerError)?;
                Ok(response.map(|mut data| {
                    Full::new(data.copy_to_bytes(data.remaining()))
                        .map_err(|never| match never {})
                        .boxed()
                }))
            })
        }),
    }
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let port = arguments.fleet()?.origin_port;
    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    loop {
        let Ok((socket, _)) = listener.accept().await else {
            // Out of files for a moment.
            tokio::time::sleep(Duration::from_millis(10)).await;
            continue;
        };
        let _ = socket.set_nodelay(true);
        tokio::spawn(
            http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(KEEP_ALIVE)
                .serve_connection(
                    TokioIo::new(socket),
                    service_fn(|request| async move {
                        answer(request, None)
                            .await
                            .map(|response| response.map(Full::new))
                    }),
                ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upload_pattern_spans_frames_and_wraps() {
        let bytes = payload(520);
        assert!(valid_upload(&bytes[..253], 0));
        assert!(valid_upload(&bytes[253..], 253));
        assert!(!valid_upload(&bytes[253..], 254));
        let mut damaged = bytes.to_vec();
        damaged[519] ^= 1;
        assert!(!valid_upload(&damaged[253..], 253));
    }

    #[tokio::test]
    async fn embedded_checks_route_and_upload_and_answers_with_the_tagged_length() {
        let post = |body| {
            Request::post("/12?fleet=11&to=device.service")
                .body(Full::new(body))
                .unwrap()
        };
        let response = answer(post(payload(3)), Some("device.service"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut data = response.into_body();
        assert_eq!(data.get_u64(), 3 ^ 11);
        assert_eq!(data.copy_to_bytes(4), payload(4));
        assert!(!data.has_remaining());
        for (body, route) in [
            (payload(3), "other.service"),
            (payload(3), "device.other"),
            (Bytes::from_static(&[0, 1, 3]), "device.service"),
        ] {
            let bad = answer(post(body), Some(route)).await.unwrap();
            assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn untagged_tcp_probes_keep_the_original_format() {
        let probe = || {
            Request::post("/10")
                .body(Full::new(Bytes::from_static(b"probe")))
                .unwrap()
        };
        let mut data = answer(probe(), None).await.unwrap().into_body();
        assert_eq!(data.get_u64(), 5);
        assert_eq!(data.get_u16(), 0);
        assert_eq!(
            answer(probe(), Some("device.service"))
                .await
                .unwrap()
                .status(),
            StatusCode::BAD_REQUEST
        );
    }
}
