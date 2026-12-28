use super::*;
use crate::post::Run;
use http::{Method, Response};

fn fleet() -> Fleet {
    serde_json::from_value(json!({
        "consumer_port": 8001, "device_port": 8002, "public_port": 8443,
        "origin_port": 8003, "token": "synthetic"
    }))
    .unwrap()
}

const PUBLIC: &str = "m3--home.fleet.test";
const PRIVATE: &str =
    "00000000000000000000000000000001.00000000000000000000000000000002.fleet.test";

fn own() -> Target {
    Target::Own(Uuid::from_u128(1), Uuid::from_u128(2))
}

fn private_route(headers: &http::HeaderMap) -> (Uuid, Uuid) {
    let id = |key: &str| Uuid::parse_str(headers[key].to_str().unwrap()).unwrap();
    (id(EXIT_NODE_ID), id(SERVICE_ID))
}

#[tokio::test]
async fn ordinary_requests_keep_their_method_route_and_body_on_both_listeners() {
    let fleet = fleet();
    for target in [own(), Target::Public(PUBLIC.into())] {
        for (method, up) in [
            (Method::GET, Bytes::new()),
            (Method::POST, Bytes::from(vec![0; 256])),
        ] {
            let Outgoing { request, expected } = target.prepare(&fleet, &up, 256, None).unwrap();
            assert!(expected.is_none());
            assert_eq!(request.method(), method);
            match &target {
                Target::Own(device, service) => {
                    assert_eq!(request.uri().to_string(), "https://localhost:8001/256");
                    assert_eq!(private_route(request.headers()), (*device, *service));
                    assert!(request.headers().contains_key(header::AUTHORIZATION));
                }
                Target::Public(_) => {
                    assert_eq!(request.uri().path(), "/256");
                    assert!(request.uri().authority().is_none());
                    assert_eq!(request.headers()[header::HOST], "m3--home.fleet.test:8443");
                    assert!(!request.headers().contains_key(header::AUTHORIZATION));
                }
            }
            assert!(request.into_body().collect().await.unwrap().to_bytes() == up);
        }
    }
}

#[tokio::test]
async fn checked_requests_bind_to_the_authority_the_exit_supplies() {
    let mut fleet = fleet();
    for (target, port, authority, up, down) in [
        (own(), 8443, PRIVATE, 65536, 65536),
        (
            Target::Public(PUBLIC.into()),
            8443,
            "m3--home.fleet.test:8443",
            4096,
            16384,
        ),
        (Target::Public(PUBLIC.into()), 443, PUBLIC, 256, 256),
    ] {
        let run = Run::start(up, down, 1, 1).unwrap();
        fleet.public_port = port;
        let Outgoing { request, expected } = target
            .prepare(&fleet, &Bytes::new(), down, Some((run, 0)))
            .unwrap();
        assert_eq!(request.method(), Method::POST);
        let (head, upload) = request.into_parts();
        let host = match target {
            Target::Own(..) => {
                let (device, service) = private_route(&head.headers);
                let proxy = |checked| {
                    crate::exits::private_proxy(fleet.origin_port, device, service, checked)
                };
                let ordinary = proxy(false);
                assert!(ordinary.host_header.is_none());
                assert_eq!(ordinary.upstream, "http://127.0.0.1:8003");
                let checked = proxy(true);
                checked.validate().unwrap();
                assert_eq!(checked.upstream, ordinary.upstream);
                checked.host_header.unwrap()
            }
            Target::Public(_) => {
                let public = head.headers[header::HOST].to_str().unwrap();
                public.strip_suffix(":443").unwrap_or(public).to_owned()
            }
        };
        assert_eq!(host, authority);
        // Forward just the method, path and body with the exit's upstream Host.
        let forwarded = Request::builder()
            .method(head.method)
            .uri(head.uri.path())
            .header(header::HOST, host)
            .body(upload)
            .unwrap();
        let reply = crate::origin::answer(forwarded, true).await.unwrap();
        let (head, body) = reply.into_parts();
        let bytes = body.collect().await.unwrap().to_bytes();
        assert_eq!(bytes.len(), down);
        let received = Response::from_parts(head, Full::new(bytes));
        expected.unwrap().check(received).await.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn swapped_or_unfinished_replies_never_produce_progress() {
    use futures_util::{StreamExt, stream};
    use http_body_util::StreamBody;
    use hyper::body::Frame;

    let run = Run::start(256, 256, 2, 2).unwrap();
    let until = Some(Instant::now() + TIMEOUT * 2);
    let (path, upload, correct) = run.request(0, PRIVATE);
    let request = Request::post(path)
        .header(header::HOST, PRIVATE)
        .body(Full::new(upload))
        .unwrap();
    let reply = crate::post::answer(request).await.into_body();
    let (_, _, wrong) = run.request(1, PRIVATE);
    let (rejected, progress) = timed_call(
        async |sent| {
            *sent = Some(switch_time_ns());
            wrong.check(Response::new(Full::new(reply.clone()))).await
        },
        until,
    )
    .await;
    assert!(matches!(rejected, Ok(Err(_))));
    assert!(progress.is_none());

    let complete = Ok::<_, std::convert::Infallible>(Frame::data(reply));
    let body = StreamBody::new(stream::iter([complete]).chain(stream::pending()));
    let (stalled, progress) = timed_call(
        async |sent| {
            *sent = Some(switch_time_ns());
            correct.check(Response::new(body)).await
        },
        until,
    )
    .await;
    assert!(stalled.is_err());
    assert!(progress.is_none());
}
