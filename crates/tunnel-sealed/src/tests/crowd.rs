//! Many who want in at once, and a relay that cuts at each moment in turn.

use super::*;

#[tokio::test(flavor = "multi_thread")]
async fn strangers_cannot_keep_an_approved_app_out() {
    let home = Home::new().await;
    let key = home.approved().await;
    // More than there is room for, and every one of them says nothing, or
    // stops halfway.
    let mut strangers = Vec::new();
    for number in 0..crate::room::STRANGERS * 3 {
        let (mut stranger, end) = duplex(1 << 16);
        home.serve(end);
        if number % 2 == 0 {
            let _ = stranger
                .write_all(b"GET /agentuplink/sealed/0 HTTP/1.1\r\n")
                .await;
        }
        strangers.push(stranger);
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    for _ in 0..3 {
        let (app, end) = duplex(1 << 16);
        home.serve(end);
        let mut http = open(app, home.machine.fingerprint(), &key, None)
            .await
            .expect("room for an app that is known");
        ask(&mut http, "").await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_app_cannot_be_kept_out_by_what_is_left_of_it() {
    let home = Home::new().await;
    let key = home.approved().await;
    // A relay that never says that the app has left.
    let mut left = Vec::new();
    for _ in 0..crate::room::OF_ONE_APP * 4 {
        let (app, near) = duplex(1 << 16);
        let (far, end) = duplex(1 << 16);
        between(near, far, |_, piece| Some(piece));
        home.serve(end);
        let mut http = open(app, home.machine.fingerprint(), &key, None)
            .await
            .expect("room for its next one");
        ask(&mut http, "").await.unwrap();
        left.push(http);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn of_many_apps_with_one_invite_one_gets_in() {
    for _ in 0..20 {
        let home = Home::new().await;
        let invite = home.invite();
        let mut asking = tokio::task::JoinSet::new();
        for _ in 0..24 {
            let (app, end) = duplex(1 << 16);
            home.serve(end);
            let secret = invite.clone();
            asking.spawn(async move {
                let key = AppKey::generate().unwrap();
                let mut http = open(app, secret.machine, &key, Some(&secret))
                    .await
                    .unwrap();
                ask(&mut http, "").await.is_ok()
            });
        }
        let inside = asking.join_all().await.into_iter().filter(|it| *it).count();
        assert_eq!(inside, 1);
        assert_eq!(home.store.approved().unwrap().len(), 1);
    }
}

/// A link has to survive a relay, or a lost network, that ends it at any
/// moment: the same app can use it again, and only that one.
#[tokio::test(flavor = "multi_thread")]
async fn a_link_that_was_cut_works_again_for_the_same_app() {
    let mut cuts = tokio::task::JoinSet::new();
    for from_app in [true, false] {
        for at in (0..3_200).step_by(37) {
            cuts.spawn(async move {
                let home = Home::new().await;
                let (invite, key) = (home.invite(), AppKey::generate().unwrap());
                let (app, near) = duplex(1 << 16);
                let (far, end) = duplex(1 << 16);
                let passed = Arc::new(AtomicUsize::new(0));
                between(near, far, move |app, mut piece| {
                    if app != from_app {
                        return Some(piece);
                    }
                    let before = passed.fetch_add(piece.len(), Ordering::SeqCst);
                    piece.truncate(at - before.min(at));
                    (!piece.is_empty()).then_some(piece)
                });
                home.serve(end);
                let first = async {
                    let mut http = open(app, invite.machine, &key, Some(&invite)).await.ok()?;
                    ask(&mut http, "").await.ok()
                };
                let _ = tokio::time::timeout(Duration::from_millis(400), first).await;
                let (app, end) = duplex(1 << 16);
                home.serve(end);
                let mut http = open(app, invite.machine, &key, Some(&invite))
                    .await
                    .unwrap();
                ask(&mut http, "").await.unwrap_or_else(|_| {
                    panic!("{at} from the app: {from_app}, {:?}", http.refusal())
                });
                // And it is spent.
                let (app, end) = duplex(1 << 16);
                home.serve(end);
                let other = AppKey::generate().unwrap();
                let mut http = open(app, invite.machine, &other, Some(&invite))
                    .await
                    .unwrap();
                assert!(ask(&mut http, "").await.is_err());
                assert_eq!(home.store.approved().unwrap().len(), 1);
            });
        }
    }
    cuts.join_all().await;
}

/// The part of an upload that came is never taken for all of it.
#[tokio::test(flavor = "multi_thread")]
async fn an_upload_that_was_cut_does_not_look_whole() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tell, mut told) = mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let tell = tell.clone();
            tokio::spawn(async move {
                let mut all = Vec::new();
                let _ = socket.read_to_end(&mut all).await;
                let _ = tell.send(all);
            });
        }
    });
    let directory = tempfile::tempdir().unwrap();
    let store = Store::in_state(directory.path());
    let origin = LoopbackOrigin::new("127.0.0.1", port).unwrap();
    let machine = Arc::new(Machine::open(store.clone(), origin, |_| {}).unwrap());
    machine.at(HOST).await.unwrap();
    let invite = store.invite(HOUR).unwrap().unwrap();
    let key = AppKey::generate().unwrap();
    let (app, near) = duplex(1 << 16);
    let (far, end) = duplex(1 << 16);
    let passed = Arc::new(AtomicUsize::new(0));
    between(near, far, move |app, piece| {
        let before = if app {
            passed.fetch_add(piece.len(), Ordering::SeqCst)
        } else {
            0
        };
        (before < 200_000).then_some(piece)
    });
    tokio::spawn(async move { machine.serve_websocket(end, HOST).await });
    let mut http = open(app, invite.machine, &key, Some(&invite))
        .await
        .unwrap();
    // No length said, as for something that streams.
    let pieces = futures_util::stream::iter(
        (0..200).map(|_| Ok(hyper::body::Frame::data(Bytes::from(vec![b'u'; 10_000])))),
    );
    let request = Request::post(format!("https://{HOST}/up"))
        .body(http_body_util::BodyExt::boxed(
            http_body_util::StreamBody::new(pieces),
        ))
        .unwrap();
    assert!(http.http.send_request(request).await.is_err());
    let all = tokio::time::timeout(Duration::from_secs(5), told.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(all.len() > 1_000, "something came");
    assert!(!all.ends_with(b"0\r\n\r\n"), "it ended as if whole");
}
