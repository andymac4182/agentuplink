use super::*;
use futures_util::{StreamExt, stream};
use http_body_util::{Full, StreamBody};
use hyper::body::Frame;
use serde_json::json;

const HOST: &str = "m1--home.fleet.test:8443";
const SIZES_TO_TRY: [(usize, usize); 3] = [(256, 256), (4096, 16384), (65536, 65536)];
type Piece = Result<Frame<Bytes>, &'static str>;

#[test]
fn explicit_opt_in_and_size_bounds_are_checked_before_allocation() {
    let parse = |args: &[&str], env: Option<&str>| {
        crate::Arguments::parse_with_mode(
            ["--dir", "."]
                .into_iter()
                .chain(args.iter().copied())
                .map(str::to_owned),
            env.map(Into::into),
        )
    };
    assert!(!parse(&[], None).unwrap().verify_posts);
    assert!(!parse(&[], Some("0")).unwrap().verify_posts);
    assert!(parse(&[], Some("1")).unwrap().verify_posts);
    assert!(
        parse(&["--verify-posts", "true"], None)
            .unwrap()
            .verify_posts
    );
    assert!(
        !parse(&["--verify-posts", "false"], Some("1"))
            .unwrap()
            .verify_posts
    );
    assert!(parse(&[], Some("invalid")).is_err());
    assert!(parse(&["--up", "65537"], Some("1")).is_err());
    assert!(parse(&["--up", "65537"], None).is_ok());
}

fn request<B>(path: &str, host: &str, body: B) -> Request<B> {
    Request::post(path)
        .header(header::HOST, host)
        .body(body)
        .unwrap()
}

fn data(bytes: Bytes) -> Piece {
    Ok(Frame::data(bytes))
}

fn fragmented(mut bytes: Bytes) -> impl Body<Data = Bytes> + Unpin {
    let mut pieces = Vec::new();
    for size in [1_usize, 17, 0, 127, 4095, 23, 4097, 9] {
        pieces.push(data(bytes.split_to(size.min(bytes.len()))));
    }
    pieces.push(data(bytes));
    StreamBody::new(stream::iter(pieces))
}

#[tokio::test]
async fn exact_upload_and_reply_survive_arbitrary_frame_boundaries() {
    for (up, down) in SIZES_TO_TRY {
        let run = Run::start(up, down, 2, 1).unwrap();
        let (path, upload, expected) = run.request(1, HOST);
        assert_eq!(upload.len(), up);
        let reply = answer(request(&path, HOST, fragmented(upload))).await;
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.body().len(), down);
        expected.check(reply.map(fragmented)).await.unwrap();
    }
}

#[tokio::test]
async fn same_length_swaps_fail_at_both_ends_for_each_identity() {
    let device = Uuid::from_u128(1);
    let service = Uuid::from_u128(2);
    let other = Uuid::from_u128(3);
    let host = private_host(device, service);
    for (up, down) in SIZES_TO_TRY {
        let run = Run::start(up, down, 2, 2).unwrap();
        let beside = Run::start(up, down, 2, 2).unwrap();
        for (wrong, index, address) in [
            (run, 1, host.clone()),
            (beside, 0, host.clone()),
            (run, 0, private_host(other, service)),
            (run, 0, private_host(device, other)),
            (run, 0, HOST.to_owned()),
        ] {
            let (path, upload, expected) = run.request(0, &host);
            let (other_path, other_upload, _) = wrong.request(index, &address);
            let bad = answer(request(&other_path, &address, Full::new(upload))).await;
            assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
            assert!(bad.body().is_empty());
            let reply = answer(request(&other_path, &address, Full::new(other_upload))).await;
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(reply.body().len(), down);
            assert!(expected.check(reply.map(Full::new)).await.is_err());
            assert!(path != other_path || host != address);
        }
    }
}

#[tokio::test]
async fn a_valid_post_must_reach_its_configured_host() {
    let run = Run::start(256, 256, 1, 1).unwrap();
    let (path, upload, _) = run.request(0, HOST);
    for host in [
        "m2--home.fleet.test:8443",
        "m1--home.fleet.test:8444",
        "127.0.0.1:8010",
    ] {
        let response = answer(request(&path, host, Full::new(upload.clone()))).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
}

#[tokio::test(start_paused = true)]
async fn same_process_workers_and_simultaneous_runs_cannot_exchange_answers() {
    let first = Run::start(256, 256, 2, 2).unwrap();
    let second = Run::start(256, 256, 1, 1).unwrap();
    let together = tokio::sync::Barrier::new(3);
    let dispatch = async |run: Run, index| {
        let (path, upload, expected) = run.request(index, HOST);
        together.wait().await;
        let reply = answer(request(&path, HOST, Full::new(upload))).await;
        assert_eq!(reply.status(), StatusCode::OK);
        (expected, reply.into_body())
    };
    let (a, b, c) = tokio::time::timeout(Duration::from_secs(1), async {
        tokio::join!(dispatch(first, 0), dispatch(first, 1), dispatch(second, 0))
    })
    .await
    .unwrap();
    for (run, index, (expected, correct), swapped) in [
        (first, 0, (a.0, a.1.clone()), b.1.clone()),
        (first, 1, (b.0, b.1), c.1.clone()),
        (second, 0, c, a.1),
    ] {
        expected
            .check(Response::new(Full::new(correct)))
            .await
            .unwrap();
        let (_, _, expected) = run.request(index, HOST);
        assert!(
            expected
                .check(Response::new(Full::new(swapped)))
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn missing_or_duplicate_host_and_noncanonical_targets_fail_closed() {
    let run = Run::start(256, 256, 1, 1).unwrap();
    let (path, upload, _) = run.request(0, HOST);
    for builder in [
        Request::post(path.as_str()),
        Request::post(path.as_str())
            .header(header::HOST, HOST)
            .header(header::HOST, HOST),
        Request::post(format!("{path}0")).header(header::HOST, HOST),
        Request::post(format!("{path}?ignored")).header(header::HOST, HOST),
        Request::post(format!("{path}/more")).header(header::HOST, HOST),
        Request::post("/256/256/not-a-run/0").header(header::HOST, HOST),
        Request::post(format!("/65537/256/{}/0", run.id.simple())).header(header::HOST, HOST),
    ] {
        let response = answer(builder.body(Full::new(upload.clone())).unwrap()).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(response.body().is_empty());
    }
}

fn damaged(bytes: Bytes) -> Vec<Vec<Piece>> {
    let n = bytes.len();
    let mut cases = vec![
        vec![],
        vec![data(bytes.slice(..n - 1))],
        vec![data(bytes.clone()), data(Bytes::from_static(b"x"))],
        vec![data(bytes.clone()), Err("synthetic read failure")],
        vec![
            data(bytes.clone()),
            Ok(Frame::trailers(http::HeaderMap::new())),
        ],
        vec![data(bytes.slice(..n / 2)), data(bytes.slice(..n / 2))],
    ];
    for at in [0, n / 2, n - 1] {
        let mut changed = bytes.to_vec();
        changed[at] ^= 1;
        cases.push(vec![data(changed.into())]);
    }
    cases
}

#[tokio::test]
async fn truncation_extra_bytes_repeated_blocks_corrupt_suffix_and_errors_cannot_pass() {
    for (up, down) in SIZES_TO_TRY {
        let run = Run::start(up, down, 1, 1).unwrap();
        let (path, upload, _) = run.request(0, HOST);
        for pieces in damaged(upload.clone()) {
            let body = StreamBody::new(stream::iter(pieces));
            let reply = answer(request(&path, HOST, body)).await;
            assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
            assert!(reply.body().is_empty());
        }
        let reply = answer(request(&path, HOST, Full::new(upload))).await;
        assert_eq!(reply.status(), StatusCode::OK);
        for pieces in damaged(reply.into_body()) {
            let (_, _, expected) = run.request(0, HOST);
            let body = StreamBody::new(stream::iter(pieces));
            assert!(expected.check(Response::new(body)).await.is_err());
        }
    }
}

#[tokio::test]
async fn reflection_length_only_replies_and_wrong_status_cannot_count() {
    let run = Run::start(256, 256, 1, 1).unwrap();
    let (path, upload, expected) = run.request(0, HOST);
    assert!(
        expected
            .check(Response::new(Full::new(upload.clone())))
            .await
            .is_err()
    );
    let mut legacy = vec![0; 256];
    legacy[..8].copy_from_slice(&256_u64.to_be_bytes());
    let (_, _, expected) = run.request(0, HOST);
    assert!(
        expected
            .check(Response::new(Full::new(Bytes::from(legacy))))
            .await
            .is_err()
    );
    let mut reply = answer(request(&path, HOST, Full::new(upload))).await;
    *reply.status_mut() = StatusCode::CREATED;
    let (_, _, expected) = run.request(0, HOST);
    assert!(expected.check(reply.map(Full::new)).await.is_err());
    let (_, _, expected) = run.request(0, HOST);
    let mut refused = Response::new(Full::new(Bytes::from_static(b"synthetic-sensitive-marker")));
    *refused.status_mut() = StatusCode::FORBIDDEN;
    assert_eq!(
        expected.check(refused).await.unwrap_err().to_string(),
        "verified POST refused"
    );
}

#[tokio::test(start_paused = true)]
async fn a_full_upload_without_eof_times_out_at_the_origin() {
    let run = Run::start(256, 256, 1, 1).unwrap();
    let (path, upload, _) = run.request(0, HOST);
    let body = StreamBody::new(stream::iter([data(upload)]).chain(stream::pending()));
    let started = tokio::time::Instant::now();
    let response = answer(request(&path, HOST, body)).await;
    assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
    let elapsed = started.elapsed();
    assert!((UPLOAD_TIMEOUT..=UPLOAD_TIMEOUT + Duration::from_millis(1)).contains(&elapsed));
    assert!(response.body().is_empty());
}

#[test]
fn verified_run_requires_a_nonempty_bounded_offer_and_every_answer() {
    for (up, down, total, callers) in [
        (0, 256, 1, 1),
        (256, 63, 1, 1),
        (65537, 256, 1, 1),
        (256, usize::MAX, 1, 1),
        (256, 256, 0, 1),
        (256, 256, 1, 0),
    ] {
        assert!(Run::start(up, down, total, callers).is_err());
    }
    let complete = json!({"asked": 2, "answered": 2, "failures": {}});
    assert_eq!(complete.clone().for_run(None).unwrap(), complete);
    assert_eq!(
        complete.clone().for_run(Some(2)).unwrap()["verified_posts"],
        2
    );
    assert!(complete.for_run(Some(3)).is_err());
    for partial in [
        json!({"asked": 2, "answered": 1, "failures": {}}),
        json!({"asked": 2, "answered": 2, "failures": {"broken":1}}),
        json!({"asked": 2, "answered": 2}),
    ] {
        assert!(partial.clone().for_run(Some(2)).is_err());
        assert_eq!(partial.clone().for_run(None).unwrap(), partial);
    }
}
