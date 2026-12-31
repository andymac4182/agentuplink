//! Answers of handlers that carry a connection.

use bytes::Bytes;
use http::{Response, StatusCode};
use http_body_util::{BodyExt, Empty};
use tunnel_connector::BoxError;

use crate::http_forward::{HttpBody, HttpHandlerError};

pub fn empty(status: StatusCode) -> Result<Response<HttpBody>, HttpHandlerError> {
    let body: HttpBody = Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed();
    let mut response = Response::new(body);
    *response.status_mut() = status;
    Ok(response)
}

/// Adapt a single-reader body to the connector's Sync response type.
pub struct SyncBody;

impl SyncBody {
    pub fn boxed(body: tunnel_connector::ReadBody) -> HttpBody {
        DirectBody(sync_wrapper::SyncWrapper::new(Some(body))).boxed()
    }
}

// Body polling has exclusive access. Keep the reader behind that same
// boundary instead of scheduling another task and prefetching its next chunk.
struct DirectBody(sync_wrapper::SyncWrapper<Option<tunnel_connector::ReadBody>>);

impl http_body::Body for DirectBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        use std::task::{Poll, ready};

        let reader = self.0.get_mut();
        let Some(body) = reader else {
            return Poll::Ready(None);
        };
        loop {
            match ready!(std::pin::Pin::new(&mut *body).poll_frame(cx)) {
                Some(Ok(frame)) if !frame.is_data() => continue,
                None => {
                    // Release the socket and its admission permit at EOF.
                    *reader = None;
                    return Poll::Ready(None);
                }
                item => return Poll::Ready(item),
            }
        }
    }
}

pub struct QueueBody(pub tokio::sync::mpsc::Receiver<Result<Bytes, BoxError>>);

impl http_body::Body for QueueBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, BoxError>>> {
        self.0
            .poll_recv(cx)
            .map(|item| item.map(|chunk| chunk.map(http_body::Frame::data)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt as _;
    use tokio::io::AsyncWriteExt as _;

    #[tokio::test]
    async fn reads_only_on_demand_and_drops_a_pending_reader() {
        let (mut writer, reader) = tokio::io::duplex(1);
        let mut body = SyncBody::boxed(tunnel_connector::reader_body(reader));
        writer.write_all(b"a").await.unwrap();
        tokio::task::yield_now().await;
        assert!(writer.write_all(b"b").now_or_never().is_none());
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(data, &b"a"[..]);
        assert!(body.frame().now_or_never().is_none());
        drop(body);
        assert!(writer.write_all(b"c").await.is_err());
    }

    #[tokio::test]
    async fn eof_releases_the_reader_even_when_the_body_is_retained() {
        let (mut writer, reader) = tokio::io::duplex(1);
        let mut body = SyncBody::boxed(tunnel_connector::reader_body(reader));
        writer.shutdown().await.unwrap();
        assert!(body.frame().await.is_none());
        let mut byte = [0];
        use tokio::io::AsyncReadExt as _;
        assert_eq!(writer.read(&mut byte).now_or_never().unwrap().unwrap(), 0);
        assert!(body.frame().await.is_none());
    }
}
