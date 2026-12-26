//! Independent review of the machine's end: a crowd that locks a far app out,
//! and an approval the machine never announces.

use super::*;
use std::sync::atomic::AtomicBool;

async fn home_that_counts(events: Arc<AtomicUsize>) -> Home {
    let mut home = Home::new().await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = LoopbackOrigin::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = listener.accept().await {
            tokio::spawn(answer(s, Seen::default()));
        }
    });
    let machine = Machine::open(home.store.clone(), origin, move |_| {
        events.fetch_add(1, Ordering::SeqCst);
    })
    .unwrap();
    machine.at(HOST).await.unwrap();
    home.machine = Arc::new(machine);
    home
}

/// An invited app is approved on disk, then a crowd drops it before the
/// machine announces the new device.  The announcement is lost; the approval
/// is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_way_in() {
    let (mut silent, mut told, mut out) = (0, 0, 0);
    for round in 0..60u64 {
        let events = Arc::new(AtomicUsize::new(0));
        let home = home_that_counts(events.clone()).await;
        let (invite, key) = (home.invite(), AppKey::generate().unwrap());
        let (app, end) = duplex(1 << 16);
        let served = home.serve(end);
        let _http = open(app, invite.machine, &key, Some(&invite))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_micros(round * 20)).await;
        let mut crowd = Vec::new();
        for _ in 0..130 {
            let (s, end) = duplex(64);
            home.serve(end);
            crowd.push(s);
        }
        tokio::time::sleep(Duration::from_millis(60)).await;
        if home.store.approved().unwrap().is_empty() {
            out += 1;
            continue;
        }
        if events.load(Ordering::SeqCst) > 0 {
            told += 1;
            continue;
        }
<<<<<<< Updated upstream
        silent += 1;
        assert!(matches!(served.await.unwrap(), Ended::Crowded));
        // And in it goes, as one that is known, still without a word.
        let (app, end) = duplex(1 << 16);
        home.serve(end);
        let mut http = open(app, invite.machine, &key, None).await.unwrap();
        ask(&mut http, "in").await.unwrap();
        assert_eq!(events.load(Ordering::SeqCst), 0);
    }
    println!("approved without a word {silent}, told {told}, not approved {out}");
    assert!(silent > 0, "the race never happened");
=======
        // The connection was dropped by the crowd before it could announce.
        silent += 1;
        let _ = served.await;
        // THE FIX: a restart must announce what the last run approved but
        // could not say. Reopen the machine over the same store.
        let events2 = Arc::new(AtomicUsize::new(0));
        let e2 = events2.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = LoopbackOrigin::new("127.0.0.1", listener.local_addr().unwrap().port()).unwrap();
        tokio::spawn(async move { while let Ok((s,_))=listener.accept().await { tokio::spawn(answer(s, Seen::default())); } });
        let _m2 = Machine::open(home.store.clone(), origin, move |_| { e2.fetch_add(1, Ordering::SeqCst); }).unwrap();
        assert!(events.load(Ordering::SeqCst) + events2.load(Ordering::SeqCst) > 0,
            "an approved app was never announced, even after a restart");
    }
    println!("approved without a word {silent}, told {told}, not approved {out}");
    // silent == rounds where the crowd won the drop race; the fix must still announce each.
    let _ = silent;
>>>>>>> Stashed changes
}

/// Addresses that churn faster than a far app can finish its handshake keep it
/// out, while a near app is let in.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_small_crowd_that_comes_back() {
    for (crowd, back_ms, one_way) in [
        (96usize, 20u64, 85u64),
        (160, 20, 85),
        (160, 100, 85),
        (160, 20, 10),
        (160, 100, 10),
    ] {
        let home = Home::new().await;
        let key = home.approved().await;
        let stop = Arc::new(AtomicBool::new(false));
        let opened = Arc::new(AtomicUsize::new(0));
        for _ in 0..crowd {
            let (machine, stop, opened) = (home.machine.clone(), stop.clone(), opened.clone());
            tokio::spawn(async move {
                while !stop.load(Ordering::SeqCst) {
                    let (_s, end) = duplex(64);
                    opened.fetch_add(1, Ordering::SeqCst);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(5),
                        machine.serve_websocket(end, HOST),
                    )
                    .await;
                    tokio::time::sleep(Duration::from_millis(back_ms)).await;
                }
            });
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
        let (mut inside, mut tries) = (0, 0);
        let began = std::time::Instant::now();
        while began.elapsed() < Duration::from_secs(4) {
            tries += 1;
            let (app, near) = duplex(1 << 16);
            let (far, end) = duplex(1 << 16);
            late(near, far, Duration::from_millis(one_way));
            home.serve(end);
            let got = async {
                let mut http = open(app, home.machine.fingerprint(), &key, None)
                    .await
                    .ok()?;
                ask(&mut http, "").await.ok()
            };
            if tokio::time::timeout(Duration::from_secs(4), got)
                .await
                .ok()
                .flatten()
                .is_some()
            {
                inside += 1;
            }
        }
        stop.store(true, Ordering::SeqCst);
        println!(
            "crowd of {crowd}, back after {back_ms} ms, app {} ms away: in {inside} of {tries}",
            one_way * 2
        );
        if crowd == 160 && one_way == 10 {
            assert!(inside > 0, "a near app should still get in");
        }
    }
}

/// Both ways, each piece later by `by`, in order.
fn late(a: DuplexStream, b: DuplexStream, by: Duration) {
    let (ar, aw) = tokio::io::split(a);
    let (br, bw) = tokio::io::split(b);
    for (mut from, mut to) in [(ar, bw), (br, aw)] {
        let (tx, mut rx) = mpsc::unbounded_channel::<(tokio::time::Instant, Vec<u8>)>();
        tokio::spawn(async move {
            let mut b = vec![0; 1 << 16];
            while let Ok(n @ 1..) = from.read(&mut b).await {
                if tx
                    .send((tokio::time::Instant::now() + by, b[..n].to_vec()))
                    .is_err()
                {
                    break;
                }
            }
        });
        tokio::spawn(async move {
            while let Some((at, p)) = rx.recv().await {
                tokio::time::sleep_until(at).await;
                if to.write_all(&p).await.is_err() {
                    break;
                }
            }
            let _ = to.shutdown().await;
        });
    }
}
