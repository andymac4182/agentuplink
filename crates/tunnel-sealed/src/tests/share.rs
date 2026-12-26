//! What one app may have open at the service, by the relay's way.

use super::*;
use crate::share::{OF_ALL, OF_ONE_APP};

/// `GET /endless` has an answer that begins and never ends.
async fn endless(mut socket: TcpStream, seen: Seen) -> io::Result<()> {
    loop {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(socket.read_u8().await?);
        }
        if !head.starts_with(b"GET /endless ") {
            let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
            socket.write_all(answer).await?;
            continue;
        }
        let answer = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n1\r\nx\r\n";
        socket.write_all(answer).await?;
        seen.open.fetch_add(1, Ordering::SeqCst);
        while !matches!(socket.read(&mut [0; 64]).await, Ok(0) | Err(_)) {}
        seen.open.fetch_sub(1, Ordering::SeqCst);
        return Ok(());
    }
}

async fn get(
    app: &mut Connection,
    path: &str,
) -> http::Response<http_body_util::combinators::BoxBody<Bytes, io::Error>> {
    let request = Request::get(format!("https://{HOST}{path}"));
    let asked = app.send(request.body(body("")).unwrap());
    let answer = tokio::time::timeout(Duration::from_secs(8), asked).await;
    answer.expect("no answer").unwrap()
}

/// A connection of an app that was let in just now.
async fn let_in(home: &Home) -> (AppKey, Connection) {
    let (key, mut app, _) = home.entered().await;
    assert_eq!(get(&mut app, "/").await.status(), StatusCode::OK);
    (key, app)
}

/// Another one of that app.
async fn enter(home: &Home, key: &AppKey) -> Connection {
    let (app, machine) = duplex(1 << 16);
    home.serve(machine);
    open(app, home.machine.fingerprint(), key, None)
        .await
        .unwrap()
}

/// Its answers never end, on two connections, and each holds a file of the
/// machine.
#[tokio::test]
async fn one_app_with_endless_answers_holds_up_only_itself() {
    let home = Home::with(endless).await;
    let (greedy, first) = let_in(&home).await;
    let mut both = [first, enter(&home, &greedy).await];
    let mut held = Vec::new();
    for n in 0..OF_ONE_APP {
        let answer = get(&mut both[n % 2], "/endless").await;
        assert_eq!(answer.status(), StatusCode::OK, "{n}");
        held.push(answer);
    }
    home.opened(OF_ONE_APP).await;
    // It has all it may have, by whichever connection it asks.
    for app in &mut both {
        let answer = get(app, "/").await;
        assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    let (_, mut app) = let_in(&home).await;
    assert_eq!(get(&mut app, "/").await.status(), StatusCode::OK);

    // It has them back once it is done with some.
    held.truncate(OF_ONE_APP - 2);
    home.opened(OF_ONE_APP - 2).await;
    assert_eq!(get(&mut both[0], "/").await.status(), StatusCode::OK);
}

/// More apps than there is room for never take more than the bound of all.
#[tokio::test]
async fn all_apps_together_have_a_bound() {
    let home = Home::with(endless).await;
    let mut held = Vec::new();
    for _ in 0..OF_ALL / OF_ONE_APP {
        let (_, mut app) = let_in(&home).await;
        for _ in 0..OF_ONE_APP {
            held.push(get(&mut app, "/endless").await);
        }
    }
    home.opened(OF_ALL).await;
    let (_, mut last, _) = home.entered().await;
    let answer = get(&mut last, "/").await;
    assert_eq!(answer.status(), StatusCode::SERVICE_UNAVAILABLE);
    held.clear();
    assert_eq!(get(&mut last, "/").await.status(), StatusCode::OK);
}

/// Requests that come all at once wait for each other, and all are answered.
#[tokio::test]
async fn more_requests_at_once_than_an_app_may_have_open_are_all_answered() {
    let home = Home::with(endless).await;
    let (_, app) = let_in(&home).await;
    let mut asked = tokio::task::JoinSet::new();
    for _ in 0..OF_ONE_APP * 4 {
        let mut app = app.clone();
        asked.spawn(async move { get(&mut app, "/").await.status() });
    }
    while let Some(status) = asked.join_next().await {
        assert_eq!(status.unwrap(), StatusCode::OK);
    }
}
