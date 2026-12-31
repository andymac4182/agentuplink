use std::{convert::Infallible, time::Duration};

use bytes::Bytes;
use http_body_util::Empty;
use hyper::{
    Method, Request, Response, StatusCode, body::Incoming, server::conn::http1, service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::timeout,
};

use super::Published;
use crate::EmbeddedIngress;

pub(super) async fn accept(
    listener: TcpListener,
    routes: watch::Receiver<Option<Published<EmbeddedIngress>>>,
    connections: usize,
) -> &'static str {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            Some(done) = tasks.join_next(), if !tasks.is_empty() => {
                if done.is_err() {
                    return "connection task failed";
                }
            }
            accepted = listener.accept(), if tasks.len() < connections => {
                let Ok((stream, _)) = accepted else {
                    return "accept failed";
                };
                let ingress = routes.borrow().clone();
                tasks.spawn(async move {
                    if let Some(ingress) = ingress {
                        let _ = ingress.route.serve_io(stream).await;
                        drop(ingress.lease);
                    } else {
                        liveness_only(stream).await;
                    }
                });
            }
        }
    }
}

// No application routes, upgrades or fabricated readiness during standby.
async fn liveness_only(stream: TcpStream) {
    let service = service_fn(|request: Request<Incoming>| async move {
        let mut response = Response::new(Empty::<Bytes>::new());
        if !matches!(*request.method(), Method::GET | Method::HEAD)
            || request.uri().path() != "/livez"
        {
            *response.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        }
        Ok::<_, Infallible>(response)
    });
    let connection = http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(16 * 1024)
        .serve_connection(TokioIo::new(stream), service);
    let _ = timeout(Duration::from_secs(3), connection).await;
}
