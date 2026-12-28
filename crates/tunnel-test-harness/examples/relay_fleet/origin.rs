//! The service behind every exit. Ordinary replies start with the upload
//! length. Opt-in POSTs require the complete matching synthetic stream.

use std::{convert::Infallible, time::Duration};

use bytes::{Buf, Bytes, buf::Chain};
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::{body::Body, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;

use crate::{Arguments, Failure};

/// As Node's server, which T3 Code uses.
const KEEP_ALIVE: Duration = Duration::from_secs(5);
const LARGEST: usize = 16 * 1024 * 1024;

static ZEROS: [u8; LARGEST] = [0; LARGEST];

pub(super) async fn answer(
    request: Request<impl Body<Data = Bytes> + Unpin>,
    verify_posts: bool,
) -> Result<Response<Full<Chain<Bytes, Bytes>>>, Infallible> {
    let asked = request
        .uri()
        .path()
        .trim_start_matches('/')
        .parse::<usize>();
    // The restart probes are still ordinary numeric GETs. A checked POST
    // arriving as a GET must not receive the legacy response.
    if verify_posts && (request.method() != http::Method::GET || asked.is_err()) {
        return Ok(crate::post::answer(request)
            .await
            .map(|bytes| Full::new(bytes.chain(Bytes::new()))));
    }
    let asked: usize = asked.unwrap_or(0).clamp(8, LARGEST);
    let mut body = request.into_body();
    let mut received = 0_u64;
    while let Some(Ok(frame)) = body.frame().await {
        received += frame.data_ref().map_or(0, |data| data.len() as u64);
    }
    let first = Bytes::copy_from_slice(&received.to_be_bytes());
    let rest = Bytes::from_static(&ZEROS[..asked - first.len()]);
    Ok(Response::new(Full::new(first.chain(rest))))
}

pub async fn run(arguments: &Arguments) -> Result<(), Failure> {
    let verify_posts = arguments.verify_posts;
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
                    service_fn(move |request| answer(request, verify_posts)),
                ),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::StatusCode;

    #[tokio::test]
    async fn ordinary_posts_and_numeric_restart_gets_keep_the_count_and_padding() {
        for (method, checked, up) in [("POST", false, 256), ("GET", false, 0), ("GET", true, 0)] {
            let request = Request::builder()
                .method(method)
                .uri("/256")
                .body(Full::new(Bytes::from(vec![1; up])))
                .unwrap();
            let reply = answer(request, checked).await.unwrap();
            assert_eq!(reply.status(), StatusCode::OK);
            let body = reply.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.len(), 256);
            assert!(body[..8] == (up as u64).to_be_bytes());
            assert!(body[8..].iter().all(|byte| *byte == 0));
        }
    }

    #[tokio::test]
    async fn mismatched_modes_and_changed_methods_never_prove_a_post() {
        let run = crate::post::Run::start(256, 256, 1, 1).unwrap();
        let host = "m1--home.fleet.test:8443";
        let (path, bytes, expected) = run.request(0, host);
        let request = Request::post(path.as_str())
            .header("host", host)
            .body(Full::new(bytes))
            .unwrap();
        let (parts, body) = answer(request, false).await.unwrap().into_parts();
        let legacy =
            Response::from_parts(parts, Full::new(body.collect().await.unwrap().to_bytes()));
        assert!(expected.check(legacy).await.is_err());
        for builder in [Request::post("/256"), Request::get(path.as_str())] {
            let request = builder
                .header("host", host)
                .body(Full::new(Bytes::new()))
                .unwrap();
            assert_eq!(
                answer(request, true).await.unwrap().status(),
                StatusCode::BAD_REQUEST
            );
        }
    }
}
