//! `[public.http_forward]`: what each setting changes.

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
    net::{TcpListener, TcpStream},
    sync::watch,
};

use crate::{
    addresses,
    beside::OWN_LISTENERS,
    support::{BYTE_STREAMS, Connector, Deployment, Host},
};

/// What the AWS script adds to a relay that has listeners of its own.
fn wide_windows() -> &'static str {
    include_str!("../../../../deploy/aws/t3-connect.sh")
        .split_once(r#"grep -Eq "^($wide)" || cat <<EOF"#)
        .and_then(|(_, rest)| rest.split_once("\nEOF"))
        .expect("the script has the settings")
        .0
}

/// The streams that relay opened, by the bytes each may have under way:
/// at most 128 KiB, 256, 512 and 1,024.
pub async fn windows(deployment: &Deployment) -> [u64; 4] {
    let request = Request::get("/metrics")
        .body(axum::body::Body::empty())
        .expect("request");
    let answer = tower::ServiceExt::oneshot(deployment.relay().metrics_router(), request)
        .await
        .expect("metrics");
    let text = axum::body::to_bytes(answer.into_body(), 1 << 20)
        .await
        .expect("a body");
    let text = String::from_utf8(text.to_vec()).expect("text");
    ["le128", "256", "512", "1024"].map(|size| {
        let name =
            format!("tunnel_relay_http_initial_response_windows_total{{window_kib=\"{size}\"}} ");
        text.lines()
            .find_map(|line| line.strip_prefix(&name))
            .and_then(|count| count.parse().ok())
            .unwrap_or_else(|| panic!("no {name}in {text}"))
    })
}

/// Answers every request, never closes a connection, and counts them.
async fn service(listener: TcpListener, connections: Arc<AtomicUsize>) {
    loop {
        let (mut socket, _) = listener.accept().await.expect("accept");
        connections.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
            let mut head = Vec::new();
            let mut chunk = [0; 4096];
            while let Ok(read @ 1..) = socket.read(&mut chunk).await {
                head.extend_from_slice(&chunk[..read]);
                if head.ends_with(b"\r\n\r\n") {
                    head.clear();
                    let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok";
                    let _ = socket.write_all(answer).await;
                }
            }
        });
    }
}

async fn start(settings: &str) -> Deployment {
    let deployment = Deployment::forwarding(settings).await;
    // The settings are for byte streams.
    let file = deployment.settings("home", "").replace(BYTE_STREAMS, "");
    let (native, _) = file.split_once("[adapter]").expect("an adapter");
    deployment.add_file("home", native).await;
    deployment
}

/// Give a port an address, and connect its device.
async fn serve(deployment: &Deployment, name: &str, port: u16) -> Connector {
    let home = deployment.tenant("home");
    let mut host = Host::start(&home.relay_url).await;
    host.port = port;
    let (token, _) = addresses::join(&home, &host, (name, "service", None), ("ann", "yes"))
        .await
        .expect("an address");
    let running = deployment.connect_host(&token);
    running.ready().await;
    host.stop();
    running
}

/// Serve `name` and count the connections its service gets.
async fn counted(deployment: &Deployment, name: &str) -> (Connector, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let connections = Arc::new(AtomicUsize::new(0));
    tokio::spawn(service(listener, connections.clone()));
    (serve(deployment, name, port).await, connections)
}

/// Lead to a proxy until told otherwise.  From then on nothing gets through,
/// and nothing says so.
async fn fall_silent(proxy: &str, silent: &watch::Sender<bool>) -> String {
    let to = proxy.trim_start_matches("http://").to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let silent = silent.subscribe();
    tokio::spawn(async move {
        while let Ok((mut device, _)) = listener.accept().await {
            let (to, mut silent) = (to.clone(), silent.clone());
            tokio::spawn(async move {
                let mut relay = TcpStream::connect(to).await.expect("the proxy");
                let falls = async { silent.wait_for(|silent| *silent).await.is_ok() };
                let fell = tokio::select! {
                    _ = tokio::io::copy_bidirectional(&mut device, &mut relay) => false,
                    fell = falls => fell,
                };
                if fell {
                    // Both ends stay open.
                    tokio::time::sleep(Duration::from_secs(60)).await;
                }
            });
        }
    });
    format!("http://{address}")
}

async fn ask(deployment: &Deployment, name: &str) {
    let answer = deployment.tenant("home").at(name, Request::get("/")).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text());
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_connection_is_kept_as_long_as_the_relay_is_told() {
    // By default it would be kept for four seconds.
    let deployment = start("idle_timeout_seconds = 1").await;
    let (running, connections) = counted(&deployment, "kept").await;
    ask(&deployment, "kept").await;
    ask(&deployment, "kept").await;
    assert_eq!(connections.load(Ordering::Relaxed), 1);
    tokio::time::sleep(Duration::from_millis(2500)).await;
    ask(&deployment, "kept").await;
    assert_eq!(connections.load(Ordering::Relaxed), 2);
    running.stop().await;
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_relay_told_to_keep_no_connection_keeps_none() {
    let deployment = start("idle_connections = 0").await;
    let (running, connections) = counted(&deployment, "fresh").await;
    for _ in 0..3 {
        ask(&deployment, "fresh").await;
    }
    assert_eq!(connections.load(Ordering::Relaxed), 3);
    running.stop().await;
    deployment.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_device_has_as_long_to_connect_as_the_relay_is_told() {
    let mut deployment = start("open_timeout_seconds = 1").await;
    let silent = watch::Sender::new(false);
    deployment.proxy = fall_silent(&deployment.proxy, &silent).await;
    let (running, _) = counted(&deployment, "slow").await;
    ask(&deployment, "slow").await;
    // Longer than the connection of that request is kept.
    tokio::time::sleep(Duration::from_secs(5)).await;
    silent.send_replace(true);
    let started = Instant::now();
    let home = deployment.tenant("home");
    let answer = home.at("slow", Request::get("/")).await;
    assert_eq!(answer.status, StatusCode::GATEWAY_TIMEOUT);
    let took = started.elapsed();
    // By default it would be seven seconds.
    assert!((1..5).contains(&took.as_secs()), "{took:?}");
    running.stop().await;
    deployment.stop().await;
}

/// At 128 KiB, a transfer from another continent moves that much a round trip.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_device_gets_the_widest_window_its_relay_allows() {
    let beside = format!("{OWN_LISTENERS}{}", wide_windows());
    for (settings, opened) in [
        ("", [0, 0, 0, 1]),
        (&beside, [0, 0, 0, 1]),
        (OWN_LISTENERS, [1, 0, 0, 0]),
    ] {
        let deployment = Deployment::with(settings).await;
        addresses::add_home(&deployment).await;
        let (running, _) = counted(&deployment, "wide").await;
        ask(&deployment, "wide").await;
        assert_eq!(windows(&deployment).await, opened, "{settings}");
        running.stop().await;
        deployment.stop().await;
    }
}

#[test]
fn the_guide_has_the_settings_of_the_script() {
    let guide = include_str!("../../../../docs/public-services.md");
    assert!(guide.contains(wide_windows()));
}
