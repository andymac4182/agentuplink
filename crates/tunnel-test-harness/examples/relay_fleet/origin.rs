//! The service behind every exit: it reads what it is sent and answers with
//! as many bytes as the path's number says.  The first eight are how many it
//! received.

use std::{convert::Infallible, time::Duration};

use bytes::{Buf, Bytes, buf::Chain};
use http::{Request, Response};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use tokio::net::TcpListener;

use crate::{Arguments, Failure};

/// As Node's server, which T3 Code uses.
const KEEP_ALIVE: Duration = Duration::from_secs(5);
const LARGEST: usize = 16 * 1024 * 1024;

static ZEROS: [u8; LARGEST] = [0; LARGEST];

async fn answer(
    request: Request<Incoming>,
) -> Result<Response<Full<Chain<Bytes, Bytes>>>, Infallible> {
    let asked = request.uri().path().trim_start_matches('/').parse();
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
                .serve_connection(TokioIo::new(socket), service_fn(answer)),
        );
    }
}
