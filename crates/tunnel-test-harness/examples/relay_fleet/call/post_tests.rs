use super::*;
use crate::post::{Run, answer};
use http::Method;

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
                    for (key, id) in [(EXIT_NODE_ID, device), (SERVICE_ID, service)] {
                        let value = request.headers()[key].to_str().unwrap();
                        assert_eq!(Uuid::parse_str(value).unwrap(), *id);
                    }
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
    let run = Run::start(256, 256, 3, 1).unwrap();
    for (index, target, port, authority) in [
        (0, own(), 8443, PRIVATE),
        (
            1,
            Target::Public(PUBLIC.into()),
            8443,
            "m3--home.fleet.test:8443",
        ),
        (2, Target::Public(PUBLIC.into()), 443, PUBLIC),
    ] {
        fleet.public_port = port;
        let Outgoing { request, expected } = target
            .prepare(&fleet, &Bytes::new(), 256, Some((run, index)))
            .unwrap();
        assert_eq!(request.method(), Method::POST);
        let (head, upload) = request.into_parts();
        // The proxy forwards the path and body, replacing Host on its upstream leg.
        let forwarded = Request::post(head.uri.path())
            .header(header::HOST, authority)
            .body(upload)
            .unwrap();
        let reply = answer(forwarded).await;
        expected.unwrap().check(reply.map(Full::new)).await.unwrap();
    }
}

#[cfg(unix)]
#[tokio::test(start_paused = true)]
async fn swapped_or_unfinished_replies_never_produce_progress() {
    use futures_util::{StreamExt, stream};
    use http::Response;
    use http_body_util::StreamBody;
    use hyper::body::Frame;

    let run = Run::start(256, 256, 2, 2).unwrap();
    let until = Some(Instant::now() + TIMEOUT * 2);
    let (path, upload, correct) = run.request(0, PRIVATE);
    let request = Request::post(path)
        .header(header::HOST, PRIVATE)
        .body(Full::new(upload))
        .unwrap();
    let reply = answer(request).await.into_body();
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
