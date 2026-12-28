//! Control the poll boundaries on each side of the sealed connection.

use std::{
    pin::Pin,
    task::{Poll, ready},
};

use hyper::rt::Executor as _;
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};

use super::*;
use crate::{
    share::{Connector, Shares},
    upload::{AppExecutor, from_app, to_service},
};

#[tokio::test]
async fn a_cancelled_upload_never_polls_its_ready_source() {
    timeout(LIMIT, async {
        let (count, mut polls) = watch::channel(0);
        let mut data = Some(Frame::data(Bytes::from_static(b"ping")));
        let source = futures_util::stream::poll_fn(move |_| {
            count.send_modify(|n| *n += 1);
            Poll::Ready(data.take().map(Ok::<_, io::Error>))
        });
        let (mut body, guard) = from_app(StreamBody::new(source).boxed());

        // Hyper's eager poll belongs to the shared HTTP/2 connection.
        assert!(futures_util::poll!(body.frame()).is_pending());
        assert_eq!(*polls.borrow(), 0);
        drop(guard.unwrap());

        // The response has gone away before the upload task first runs.
        AppExecutor.execute(async move {
            let _ = body.frame().await;
        });
        while polls.changed().await.is_ok() {}
        assert_eq!(*polls.borrow(), 0);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn a_full_write_queue_does_not_poison_the_next_post() {
    timeout(LIMIT, async {
        let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let url = format!("http://{}", origin.local_addr().unwrap());
        let share = Shares::new(8).of(Fingerprint([0; 32]));
        let mut http = HttpConnector::new();
        http.set_nodelay(true);
        let client = Client::builder(TokioExecutor::new())
            .http1_writev(true)
            .build(Connector { http, share });

        // Fill Hyper's 16-buffer write queue on the write poll immediately
        // after a flush. Content-Length ends the request while the source
        // still reports is_end_stream() == false.
        const BYTES: &[u8; 16] = b"0123456789abcdef";
        let (release, mut gate) = oneshot::channel();
        let (waiting, second_poll) = oneshot::channel();
        let mut waiting = Some(waiting);
        let (sent, frames) = watch::channel(0);
        let mut bytes = BYTES.iter();
        let source = futures_util::stream::poll_fn(move |cx| {
            if waiting.is_some() {
                ready!(Pin::new(&mut gate).poll(cx)).unwrap();
                waiting.take().unwrap().send(cx.waker().clone()).unwrap();
                return Poll::Pending;
            }
            let byte = bytes.next().expect("polled past Content-Length");
            sent.send_modify(|n| *n += 1);
            let chunk = Bytes::from_static(std::slice::from_ref(byte));
            Poll::Ready(Some(Ok(Frame::data(chunk))))
        });
        let upload = Request::post(format!("{url}/upload"))
            .header(header::CONTENT_LENGTH, BYTES.len())
            .body(StreamBody::new(source).boxed())
            .unwrap();
        let (answer, mut socket) = tokio::join!(to_service(&client, upload), async {
            let mut socket = origin.accept().await.unwrap().0;
            head(&mut socket, "/upload").await;
            socket
                .write_all(b"HTTP/1.1 413 Content Too Large\r\nContent-Length: 4\r\n\r\nstop")
                .await
                .unwrap();
            socket
        });
        // Consume the response but keep the machine's guard alive.
        let mut answer = answer.unwrap();
        assert_eq!(answer.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(answer.body_mut().collect().await.unwrap().to_bytes() == "stop");

        release.send(()).unwrap();
        // On this single-thread runtime the driver gets its second poll
        // before the test can wake it. Require that exact schedule.
        let _wake = second_poll.await.unwrap();
        assert_eq!(*frames.borrow(), BYTES.len());
        let mut received = [0; BYTES.len()];
        socket.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, BYTES);

        let next = Request::post(format!("{url}/next"))
            .body(Full::new(Bytes::from_static(b"ping")).map_err(|never| match never {}).boxed())
            .unwrap();
        let request = to_service(&client, next);
        tokio::pin!(request);
        tokio::select! {
            biased;
            result = &mut request => panic!("second POST ended before delivery: {:?}", result.err()),
            () = head(&mut socket, "/next") => {}
        }
        let mut payload = [0; 4];
        socket.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"ping");
        drop(answer);
        socket.write_all(b"HTTP/1.1 204 No Content\r\n\r\n").await.unwrap();
        assert_eq!(request.await.unwrap().status(), StatusCode::NO_CONTENT);
    })
    .await
    .unwrap();
}
