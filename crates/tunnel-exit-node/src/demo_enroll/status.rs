//! The built-in loopback HTTP status service for the guest demo.
//!
//! This deliberately mirrors `deploy/aws/status.py`: it serves only three
//! fixed targets and never reads credentials, logs requests, or exposes a
//! filesystem. The caller should select [`Status::serve`] against its
//! supervisor cancellation future; dropping that future drops the owned
//! connection set as well as the listener.

#![cfg(unix)]

use bytes::Bytes;
use http::{
    HeaderValue, Method, Request, Response, StatusCode,
    header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, TRANSFER_ENCODING},
};
use http_body_util::Full;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, str};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{Duration, timeout},
};

const MAX_CONNECTIONS: usize = 32;
const MAX_REQUEST_BYTES: usize = 16 * 1024;
const MAX_TARGET_BYTES: usize = 1024;
const CONNECTION_DEADLINE: Duration = Duration::from_secs(3);

/// A loopback-only synthetic status listener.
pub(super) struct Status {
    listener: TcpListener,
    port: u16,
}

impl Status {
    /// Bind only to IPv4 loopback. Port zero asks the kernel for an ephemeral
    /// port; a resumed guest passes its configured port instead.
    pub(super) async fn bind(port: u16) -> Result<Self, &'static str> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|_| "status service could not bind")?;
        let port = listener
            .local_addr()
            .map_err(|_| "status service address unavailable")?
            .port();
        Ok(Self { listener, port })
    }

    /// Return the kernel-assigned or explicitly requested loopback port.
    pub(super) fn port(&self) -> u16 {
        self.port
    }

    /// Serve requests until the listener fails or the caller drops this
    /// future in a `tokio::select!` with its supervisor cancellation.
    ///
    /// Every accepted connection remains in this owned [`JoinSet`]. There are
    /// no detached tasks; dropping the future aborts the set and closes all
    /// outstanding sockets.
    pub(super) async fn serve(self, device: &str) -> Result<(), &'static str> {
        let label = guest_label(device)?;
        let mut connections = JoinSet::new();
        let listener = self.listener;

        loop {
            tokio::select! {
                biased;
                completed = connections.join_next(), if !connections.is_empty() => {
                    // A connection's error is local to that connection. The
                    // listener remains useful for the next request, and no
                    // error payload is printed or retained.
                    let _ = completed;
                }
                accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                    let (stream, _) = accepted.map_err(|_| "status service accept failed")?;
                    let label = label.clone();
                    connections.spawn(async move {
                        serve_connection(stream, label).await;
                    });
                }
            }
        }
    }
}

async fn serve_connection(stream: TcpStream, label: String) {
    let io = TokioIo::new(stream);
    let service = service_fn(move |request| {
        let label = label.clone();
        async move { Ok::<_, Infallible>(response_for(request, &label)) }
    });
    let mut builder = http1::Builder::new();
    builder.keep_alive(false).max_buf_size(MAX_REQUEST_BYTES);
    let connection = builder.serve_connection(io, service);
    let _ = timeout(CONNECTION_DEADLINE, connection).await;
}

fn guest_label(device: &str) -> Result<String, &'static str> {
    let prefix = device
        .as_bytes()
        .get(..8)
        .ok_or("status service requires a UUID device id")?;
    if !prefix.iter().all(u8::is_ascii_hexdigit) {
        return Err("status service requires a UUID device id");
    }
    let prefix = str::from_utf8(prefix).map_err(|_| "status service requires a UUID device id")?;
    Ok(format!("guest-{prefix}"))
}

fn response_for(request: Request<Incoming>, label: &str) -> Response<Full<Bytes>> {
    let head = request.method() == Method::HEAD;
    if request.method() != Method::GET && !head {
        return empty_response(StatusCode::NOT_IMPLEMENTED);
    }
    if request_has_body(&request) {
        return empty_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let target = request
        .uri()
        .path_and_query()
        .map_or("", |path_and_query| path_and_query.as_str());
    if target.len() > MAX_TARGET_BYTES {
        return empty_response(StatusCode::URI_TOO_LONG);
    }
    let Some(detail) = status_path(target) else {
        return empty_response(StatusCode::NOT_FOUND);
    };

    let body = status_body(label, detail);
    let body_len = body.len();
    let body = if head { Bytes::new() } else { body };
    let mut response = Response::new(Full::new(body));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&body_len.to_string()).expect("decimal body length is valid"),
    );
    response
}

fn request_has_body(request: &Request<Incoming>) -> bool {
    if request.headers().contains_key(TRANSFER_ENCODING) {
        return true;
    }
    request.headers().get(CONTENT_LENGTH).is_some_and(|length| {
        length
            .to_str()
            .ok()
            .and_then(|length| length.parse::<u64>().ok())
            != Some(0)
    })
}

fn empty_response(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
    response
}

fn status_path(target: &str) -> Option<bool> {
    match target {
        "/" | "/status" => Some(false),
        "/status?detail=1" => Some(true),
        _ => None,
    }
}

fn status_body(label: &str, detail: bool) -> Bytes {
    let body = if detail {
        format!(
            "{{\"status\": \"ok\", \"client\": \"{label}\", \"path\": \"/status\", \"detail\": 1}}\n"
        )
    } else {
        format!("{{\"status\": \"ok\", \"client\": \"{label}\"}}\n")
    };
    Bytes::from(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guest_label_uses_only_the_first_uuid_octet_text() {
        assert_eq!(
            guest_label("01234567-89ab-cdef-0123-456789abcdef").unwrap(),
            "guest-01234567"
        );
    }

    #[test]
    fn status_paths_and_bodies_match_python_fixture() {
        assert_eq!(status_path("/"), Some(false));
        assert_eq!(status_path("/status"), Some(false));
        assert_eq!(status_path("/status?detail=1"), Some(true));
        assert_eq!(status_path("/status?detail=0"), None);
        assert_eq!(
            status_body("guest-01234567", false).as_ref(),
            b"{\"status\": \"ok\", \"client\": \"guest-01234567\"}\n"
        );
        assert_eq!(
            status_body("guest-01234567", true).as_ref(),
            b"{\"status\": \"ok\", \"client\": \"guest-01234567\", \"path\": \"/status\", \"detail\": 1}\n"
        );
    }

    #[tokio::test]
    async fn dropping_status_releases_the_loopback_port() {
        let status = Status::bind(0).await.expect("bind loopback status port");
        let port = status.port();
        assert_ne!(port, 0);
        drop(status);

        let rebound = TcpListener::bind(("127.0.0.1", port))
            .await
            .expect("dropped status listener releases its port");
        drop(rebound);
    }
}
