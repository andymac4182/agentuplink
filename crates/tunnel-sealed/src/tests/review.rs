//! What an independent review found: a crowd that kept a far app out, and an
//! approval that the machine never announced.

use std::sync::atomic::AtomicBool;

use super::*;
use crate::{
    FIRST,
    pass::{self, PassKey},
};

/// The home's machine as after a restart, which counts whom it announces.
async fn that_counts(home: &Home) -> (Arc<Machine>, Arc<AtomicUsize>) {
    let told = Arc::new(AtomicUsize::new(0));
    let (counts, origin) = (told.clone(), home.machine.origin());
    let machine = Machine::open(home.store.clone(), origin, move |_| {
        counts.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    machine.at(HOST).await.unwrap();
    (Arc::new(machine), told)
}

/// Whatever moment a crowd picks to push an invited app out, the machine says
/// that it approved it, if it did.  And the app comes in with the same invite,
/// so nobody is lost between the two.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_app_is_approved_without_a_word() {
    let mut approved = 0;
    // An approval waits for the disk: well under a millisecond on some, 30 on
    // others.  The first round times one that nobody disturbs, and the crowd
    // comes at moments from the start of that to well after its end.
    let mut usual = Duration::ZERO;
    for round in 0..30 {
        let mut home = Home::new().await;
        let (machine, told) = that_counts(&home).await;
        home.machine = machine;
        let (invite, key) = (home.invite(), Arc::new(AppKey::generate().unwrap()));
        // As the relay that repeats this app's pass, and as strangers.
        let (app, near) = duplex(1 << 16);
        let (far, end) = duplex(1 << 16);
        let (keep, mut kept) = mpsc::unbounded_channel();
        between(near, far, move |app, piece| {
            if app {
                let _ = keep.send(piece.clone());
            }
            Some(piece)
        });
        let served = home.serve(end);
        let opening = tokio::spawn({
            let (invite, key) = (invite.clone(), key.clone());
            async move { open(app, invite.machine, &key, Some(&invite)).await }
        });
        let request = kept.recv().await.unwrap();
        if round == 0 {
            let asked = std::time::Instant::now();
            while told.load(Ordering::SeqCst) == 0 {
                assert!(asked.elapsed() < Duration::from_secs(10), "no approval");
                tokio::time::sleep(Duration::from_micros(50)).await;
            }
            usual = asked.elapsed();
        }
        tokio::time::sleep(usual * round / 20).await;
        let mut crowd = Vec::new();
        for _ in 0..crate::room::OF_ONE_APP * 2 {
            let (mut one, end) = duplex(1 << 14);
            home.serve(end);
            one.write_all(&request).await.unwrap();
            crowd.push(one);
        }
        tokio::time::sleep(usual.max(Duration::from_millis(10)) * 2).await;
        if served.is_finished() {
            assert!(matches!(served.await.unwrap(), Ended::Crowded));
        }
        let there = home.store.approved().unwrap().len();
        // The first round is approved whatever the crowd does.
        approved += if round == 0 { 0 } else { there };
        let said = async {
            while told.load(Ordering::SeqCst) < there {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(4), said)
            .await
            .expect("approved without a word");
        let _ = opening.await;
        drop(crowd);
        let (app, end) = duplex(1 << 16);
        home.serve(end);
        let again = open(app, invite.machine, &key, Some(&invite)).await;
        ask(&mut again.unwrap(), "").await.unwrap();
    }
    assert!(approved > 0);
}

/// A machine that stopped after an approval and before it could say so says it
/// when it starts, once.
#[tokio::test]
async fn an_approval_is_announced_after_a_restart() {
    let home = Home::new().await;
    let app = Fingerprint::of(b"an app");
    let redeemed = home
        .store
        .redeem(&home.invite().secret(), app, &PassKey::of(b"1"), "Test");
    assert!(redeemed.unwrap().is_some());
    assert_eq!(that_counts(&home).await.1.load(Ordering::SeqCst), 1);
    assert_eq!(that_counts(&home).await.1.load(Ordering::SeqCst), 0);
    // Nor one that is gone again.
    let gone = Fingerprint::of(b"gone");
    let redeemed = home
        .store
        .redeem(&home.invite().secret(), gone, &PassKey::of(b"1"), "Test");
    assert!(redeemed.unwrap().is_some());
    home.store.remove(gone).unwrap();
    assert_eq!(that_counts(&home).await.1.load(Ordering::SeqCst), 0);
}

/// An app that lost its connection while its invite was being used comes back
/// at once.  Whichever of the two uses it, the other is the same app.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_is_not_told_that_it_used_its_own_invite() {
    // Few at once: with all 200 the slowest one takes as long as the test, and
    // on a slow disk that is more than a machine waits for an app.
    let few = Arc::new(tokio::sync::Semaphore::new(16));
    let mut rounds = tokio::task::JoinSet::new();
    for round in 0..200 {
        let few = few.clone();
        rounds.spawn(async move {
            let _one = few.acquire_owned().await.unwrap();
            let home = Home::new().await;
            let (invite, key) = (home.invite(), AppKey::generate().unwrap());
            let come = |after, key| {
                let (home, invite) = (&home, &invite);
                async move {
                    tokio::time::sleep(Duration::from_micros(after)).await;
                    let (app, end) = duplex(1 << 16);
                    home.serve(end);
                    let mut http = open(app, invite.machine, key, Some(invite)).await.unwrap();
                    let answer = ask(&mut http, "").await.map(drop).ok();
                    answer.ok_or_else(|| http.refusal())
                }
            };
            let (first, again) = tokio::join!(come(0, &key), come(round * 50, &key));
            assert_eq!((first, again), (Ok(()), Ok(())), "{round}");
            // Another app gets nothing from it.
            let other = AppKey::generate().unwrap();
            let refused = Err(Some(Refusal::InviteInvalid));
            assert_eq!(come(0, &other).await, refused);
            assert!(!home.store.is_approved(other.id()).unwrap());
        });
    }
    while let Some(round) = rounds.join_next().await {
        round.unwrap();
    }
}

/// What each of a crowd does before it waits.
#[derive(Clone, Copy, Debug)]
enum Stranger {
    Silent,
    /// Asks for the WebSocket, with a TLS hello of its own and a made-up pass.
    WithPass,
    /// Comes as an app does and shows a key that nobody approved.
    Handshakes,
}

async fn come(stranger: Stranger, machine: Fingerprint, io: DuplexStream) {
    match stranger {
        Stranger::Silent => {}
        Stranger::WithPass => {
            let mut request = format!("ws://{HOST}{PATH}").into_client_request().unwrap();
            let headers = request.headers_mut();
            headers.insert(FIRST, "FgMBAAA".parse().unwrap());
            let made_up = PassKey::of(b"made up").pass(b"FgMBAAA");
            headers.insert(pass::PASS, made_up.parse().unwrap());
            let _open = tokio_tungstenite::client_async(request, io).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            return;
        }
        Stranger::Handshakes => {
            let key = AppKey::generate().unwrap();
            if let Ok(mut http) = open(io, machine, &key, None).await {
                let _ = ask(&mut http, "").await;
            }
            return;
        }
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    drop(io);
}

/// Strangers that come back faster than a far app can finish its handshake.
/// `asked` is whether the app's request is there when its connection opens, as
/// behind a relay.
async fn crowded(size: usize, stranger: Stranger, one_way: u64, asked: bool) -> (usize, usize) {
    let home = Home::new().await;
    let key = home.approved().await;
    let stop = Arc::new(AtomicBool::new(false));
    for _ in 0..size {
        let (machine, stop) = (home.machine.clone(), stop.clone());
        tokio::spawn(async move {
            while !stop.load(Ordering::SeqCst) {
                let (one, end) = duplex(1 << 14);
                let id = machine.fingerprint();
                tokio::select! {
                    _ = machine.serve_websocket(end, HOST) => {}
                    () = come(stranger, id, one) => {}
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (mut inside, mut tries) = (0, 0);
    let began = std::time::Instant::now();
    while began.elapsed() < Duration::from_secs(2) {
        tries += 1;
        let (app, near) = duplex(1 << 16);
        let (far, end) = duplex(1 << 16);
        late(near, far, Duration::from_millis(one_way));
        if asked {
            once_asked(&home, end);
        } else {
            home.serve(end);
        }
        let got = async {
            let mut http = open(app, home.machine.fingerprint(), &key, None)
                .await
                .ok()?;
            ask(&mut http, "").await.ok()
        };
        let got = tokio::time::timeout(Duration::from_secs(4), got).await;
        inside += usize::from(matches!(got, Ok(Some(_))));
    }
    stop.store(true, Ordering::SeqCst);
    (inside, tries)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_crowd_that_comes_back_keeps_no_app_out() {
    for (size, stranger, one_way, asked) in [
        (160, Stranger::Silent, 85, true),
        (160, Stranger::Silent, 10, true),
        (160, Stranger::Silent, 85, false),
        (600, Stranger::Silent, 85, false),
        (160, Stranger::WithPass, 85, true),
        (64, Stranger::Handshakes, 85, true),
    ] {
        let (inside, tries) = crowded(size, stranger, one_way, asked).await;
        assert!(tries > 0);
        assert_eq!(
            inside, tries,
            "{size} of {stranger:?}, {one_way} ms away, {asked}"
        );
    }
}

/// Such a connection goes by its age, with or without part of a request.
#[tokio::test(start_paused = true)]
async fn who_asks_for_nothing_is_gone_soon() {
    let home = Home::new().await;
    let mut silent = Vec::new();
    for number in 0..200 {
        let (mut one, end) = duplex(1 << 14);
        home.serve(end);
        if number % 2 == 0 {
            one.write_all(b"GET /agentuplink/sealed/0 HTTP/1.1\r\n")
                .await
                .unwrap();
        }
        silent.push(one);
    }
    tokio::time::sleep(crate::machine::ASK / 2).await;
    assert_eq!(home.machine.room.guests(), 200);
    tokio::time::sleep(crate::machine::ASK).await;
    assert_eq!(home.machine.room.guests(), 0);
}

/// Someone who has read an app's request can repeat its pass.  That is worth
/// nothing against what the app has open.
#[tokio::test(flavor = "multi_thread")]
async fn a_repeated_pass_pushes_out_nobody_who_is_in() {
    let home = Home::new().await;
    let key = home.approved().await;
    let (app, mut kept, _served) = recorded(&home);
    let mut http = open(app, home.machine.fingerprint(), &key, None)
        .await
        .unwrap();
    ask(&mut http, "").await.unwrap();
    let request = kept.try_recv().unwrap().1;
    let (mut crowd, mut served) = (Vec::new(), Vec::new());
    for _ in 0..crate::room::OF_ONE_APP * 4 {
        let (mut one, end) = duplex(1 << 14);
        served.push(home.serve(end));
        one.write_all(&request).await.unwrap();
        crowd.push(one);
    }
    // All that are too many leave, and for that alone.  A busy computer takes a
    // while to read 128 requests.
    let too_many = served.len() - crate::room::OF_ONE_APP;
    let gone = async {
        while served.iter().filter(|it| it.is_finished()).count() < too_many {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), gone)
        .await
        .expect("too many stay");
    for one in served.into_iter().filter(JoinHandle::is_finished) {
        let ended = one.await.unwrap();
        assert!(matches!(ended, Ended::Crowded), "{ended:?}");
    }
    ask(&mut http, "still here").await.unwrap();
    // One of them each, the app's own and what is left of making the home.
    assert!(home.machine.room.guests() <= crate::room::OF_ONE_APP + 2);
}

/// Serve it once its request is there, as a relay does.
fn once_asked(home: &Home, mut from: DuplexStream) {
    let machine = home.machine.clone();
    tokio::spawn(async move {
        let mut request = Vec::with_capacity(1 << 14);
        from.read_buf(&mut request).await?;
        let (mut near, end) = duplex(1 << 16);
        near.write_all(&request).await?;
        tokio::join!(
            machine.serve_websocket(end, HOST),
            tokio::io::copy_bidirectional(&mut from, &mut near),
        )
        .1
    });
}

/// Both ways, each piece later by `by`, in order.
fn late(a: DuplexStream, b: DuplexStream, by: Duration) {
    let (from_a, to_a) = tokio::io::split(a);
    let (from_b, to_b) = tokio::io::split(b);
    for (mut from, mut to) in [(from_a, to_b), (from_b, to_a)] {
        let (send, mut wait) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        tokio::spawn(async move {
            let mut buffer = vec![0; 1 << 16];
            while let Ok(read @ 1..) = from.read(&mut buffer).await {
                let at = tokio::time::Instant::now() + by;
                if send.send((at, buffer[..read].to_vec())).is_err() {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some((at, piece)) = wait.recv().await {
                tokio::time::sleep_until(at).await;
                if to.write_all(&piece).await.is_err() {
                    break;
                }
            }
            let _ = to.shutdown().await;
        });
    }
}

/// Machines let apps in before they kept what those make their passes with, and
/// a file can be damaged.
#[tokio::test(flavor = "multi_thread")]
async fn an_app_from_before_makes_good_passes_once_it_came_in_again() {
    let home = Home::new().await;
    let key = home.approved().await;
    let known = || home.store.expected().iter().any(|it| it.id == key.id());
    assert!(known());
    for how in ["gone", "damaged"] {
        if how == "gone" {
            home.store.forget_passes();
        } else {
            home.store.damage_pass(key.id());
        }
        assert!(!known(), "{how}");
        let (app, end) = duplex(1 << 16);
        home.serve(end);
        let mut http = open(app, home.machine.fingerprint(), &key, None)
            .await
            .unwrap();
        ask(&mut http, "").await.unwrap();
        assert!(known(), "{how}");
    }
}
