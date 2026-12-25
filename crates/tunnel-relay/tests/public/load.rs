//! Many short requests to one address, whose service closes connections.

use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use http::{Request, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use tunnel_exit_node::connector::Event;

use crate::{addresses, support::Host};

const CALLERS: usize = 8;
const LOAD: Duration = Duration::from_secs(8);

/// Closes instead of a whole answer, and what it sends before.  It acted on
/// each of them, and only the first may be asked of it twice.
const GONE: [(&str, &str); 4] = [
    ("/silent", ""),
    ("/part", "HTTP/1.1 200 OK\r\ncontent-le"),
    ("/hints", "HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\n"),
    ("/junk", "what is this\r\n\r\n"),
];

/// A service that keeps a connection open, except after an upgrade it refused
/// and after `/once`.  Like Node it says so for neither.
async fn service(listener: TcpListener, acted: Arc<AtomicUsize>) {
    loop {
        let (mut socket, _) = listener.accept().await.expect("accept");
        let acted = acted.clone();
        tokio::spawn(async move {
            let mut head = Vec::new();
            loop {
                let mut chunk = [0; 4096];
                match socket.read(&mut chunk).await {
                    Ok(read) if read > 0 => head.extend_from_slice(&chunk[..read]),
                    _ => return,
                }
                if !head.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let asked = String::from_utf8_lossy(&head);
                let path = asked.split(' ').nth(1).unwrap_or_default();
                if let Some((_, part)) = GONE.iter().find(|(gone, _)| *gone == path) {
                    acted.fetch_add(1, Ordering::Relaxed);
                    let _ = socket.write_all(part.as_bytes()).await;
                    return;
                }
                let refused = head.starts_with(b"GET /ws ");
                let closes = refused || head.starts_with(b"GET /once ");
                head.clear();
                let status = if refused {
                    "426 Upgrade Required"
                } else {
                    "200 OK"
                };
                let answer = format!("HTTP/1.1 {status}\r\ncontent-length: 2\r\n\r\nok");
                if socket.write_all(answer.as_bytes()).await.is_err() || closes {
                    return;
                }
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_service_that_closes_connections_costs_no_request_and_no_session() {
    let deployment = addresses::start().await;
    let home = deployment.tenant("home");
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let mut host = Host::start(&home.relay_url).await;
    host.port = listener.local_addr().expect("address").port();
    let acted = Arc::new(AtomicUsize::new(0));
    let serving = tokio::spawn(service(listener, acted.clone()));
    let asked = ("load", "service", None);
    let (token, _) = addresses::join(&home, &host, asked, ("ann", "yes"))
        .await
        .expect("an address");
    let mut running = deployment.connect_host(&token);
    running.ready().await;

    // On the first request of a connection the service is at fault, not the
    // connection's age, so nothing is repeated.
    let gone = home.at("load", Request::get("/silent")).await;
    assert_eq!(gone.status, StatusCode::BAD_GATEWAY);
    assert_eq!(acted.swap(0, Ordering::Relaxed), 1);

    let started = Instant::now();
    let caller = || async {
        while started.elapsed() < LOAD {
            for path in ["/", "/once"] {
                let answer = home.at("load", Request::get(path)).await;
                assert_eq!(answer.status, StatusCode::OK, "{path}: {}", answer.text());
            }
            let upgrade = Request::get("/ws")
                .header("connection", "Upgrade")
                .header("upgrade", "websocket");
            let answer = home.at("load", upgrade).await;
            assert_eq!(answer.status, StatusCode::UPGRADE_REQUIRED);
        }
    };
    futures_util::future::join_all((0..CALLERS).map(|_| caller())).await;

    // On a connection that answered before, only a safe request without a
    // byte of an answer is sent again.
    for (method, path, times) in [
        ("GET", "/silent", 2),
        ("POST", "/silent", 1),
        ("GET", "/part", 1),
        ("GET", "/hints", 1),
        ("GET", "/junk", 1),
    ] {
        let kept = home.at("load", Request::get("/")).await;
        assert_eq!(kept.status, StatusCode::OK);
        let gone = home
            .at("load", Request::builder().method(method).uri(path))
            .await;
        assert_eq!(gone.status, StatusCode::BAD_GATEWAY, "{method} {path}");
        assert_eq!(acted.swap(0, Ordering::Relaxed), times, "{method} {path}");
    }

    // A stream that does not end cleanly shows after five seconds.
    tokio::time::sleep(Duration::from_secs(6)).await;
    while let Ok(event) = running.events.try_recv() {
        assert!(!matches!(event, Event::Disconnected { .. }), "{event:?}");
    }
    running.stop().await;
    serving.abort();
    host.stop();
    deployment.stop().await;
}
