//! What a device far from its relay costs, as byte streams and behind the
//! HTTP proxy.  Prints a table; run it with `--nocapture`.

use std::time::{Duration, Instant};

use http::{Request, StatusCode};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::mpsc,
};

use crate::{
    addresses,
    support::{BYTE_STREAMS, Connector, DOMAIN, Deployment, HTTP_PROXY, Host},
};

const ONE_WAY: Duration = Duration::from_millis(100);
const ROUND_TRIP: f64 = 0.2;
const LARGE: usize = 2 * 1024 * 1024;

/// Every byte arrives [`ONE_WAY`] later, however many are on the way.
async fn later(mut from: impl AsyncRead + Unpin, mut to: impl AsyncWrite + Unpin) {
    let (sender, mut arrived) = mpsc::unbounded_channel::<(Instant, Vec<u8>)>();
    let read = async move {
        let mut chunk = vec![0; 64 * 1024];
        while let Ok(read @ 1..) = from.read(&mut chunk).await {
            let _ = sender.send((Instant::now() + ONE_WAY, chunk[..read].to_vec()));
        }
    };
    let write = async move {
        while let Some((at, bytes)) = arrived.recv().await {
            tokio::time::sleep_until(at.into()).await;
            if to.write_all(&bytes).await.is_err() {
                return;
            }
        }
    };
    tokio::join!(read, write);
}

async fn far_away(proxy: &str) -> String {
    let to = proxy.trim_start_matches("http://").to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        while let Ok((device, _)) = listener.accept().await {
            let relay = TcpStream::connect(&to).await.expect("the proxy");
            let _ = (device.set_nodelay(true), relay.set_nodelay(true));
            let (from_device, to_device) = device.into_split();
            let (from_relay, to_relay) = relay.into_split();
            tokio::spawn(later(from_device, to_relay));
            tokio::spawn(later(from_relay, to_device));
        }
    });
    format!("http://{address}")
}

/// The round trips that each kind of request took, the lesser of two.
async fn measure(table: &str) -> Vec<(&'static str, f64)> {
    let mut deployment = Deployment::empty().await;
    let file = deployment.settings("home", "").replace(BYTE_STREAMS, "");
    let (native, _) = file.split_once("[adapter]").expect("an adapter");
    let settings = format!("{native}\n{table}");
    deployment.add_file("home", &settings).await;
    let home = deployment.tenant("home");
    let host = Host::start(&home.relay_url).await;
    let asked = ("app", "service", None);
    let (token, _) = addresses::join(&home, &host, asked, ("ann", "yes"))
        .await
        .expect("an address");
    deployment.proxy = far_away(&deployment.proxy).await;
    let running: Connector = deployment.connect_host(&token);
    running.ready().await;
    let name = format!("app--home.{DOMAIN}");
    let large = "x".repeat(LARGE);

    let get = async || {
        let answer = deployment.send(&name, Request::get("/seen"), "").await;
        assert_eq!(answer.status, StatusCode::OK);
    };
    let post = async |body: &str| {
        let answer = deployment.send(&name, Request::post("/large"), body).await;
        assert_eq!(answer.body.len(), body.len());
    };
    let open = async || {
        let stream = deployment.dial(&name).await;
        let _socket = tokio_tungstenite::client_async(format!("wss://{name}/ws"), stream)
            .await
            .expect("WebSocket");
    };
    // Longer than either path keeps anything ready.
    let quiet = async || tokio::time::sleep(Duration::from_millis(4500)).await;
    let mut least = [f64::MAX; 6];
    for _ in 0..2 {
        let mut note = |kind: usize, started: Instant| {
            let took = started.elapsed().as_secs_f64() / ROUND_TRIP;
            least[kind] = least[kind].min(took);
        };
        quiet().await;
        let started = Instant::now();
        get().await;
        note(0, started);
        let started = Instant::now();
        get().await;
        note(1, started);
        let started = Instant::now();
        post("a small body").await;
        note(2, started);
        let started = Instant::now();
        open().await;
        note(3, started);
        quiet().await;
        let started = Instant::now();
        open().await;
        note(4, started);
        let started = Instant::now();
        post(&large).await;
        note(5, started);
    }
    running.stop().await;
    host.stop();
    deployment.stop().await;
    let kinds = [
        "GET after a pause",
        "GET just after another",
        "small POST",
        "WebSocket just after a request",
        "WebSocket after a pause",
        "2 MiB there and back",
    ];
    kinds.into_iter().zip(least).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn the_proxy_costs_no_more_round_trips_than_a_byte_stream() {
    // A busy machine only ever adds to a time, and a round trip too many is
    // there every time. So keep the least of each, and measure again while
    // one is too much.
    const ROUNDS: usize = 4;
    let mut least: Option<[Vec<(&str, f64)>; 2]> = None;
    let mut too_much = Vec::new();
    for _ in 0..ROUNDS {
        let (streams, proxied) = tokio::join!(measure(""), measure(HTTP_PROXY));
        let mut now = [streams, proxied];
        for (now, before) in now.iter_mut().zip(least.iter().flatten()) {
            for ((_, now), (_, before)) in now.iter_mut().zip(before) {
                *now = now.min(*before);
            }
        }
        let [streams, proxied] = &now;
        println!(
            "{:<32}{:>12}{:>12}",
            "round trips", "byte stream", "HTTP proxy"
        );
        too_much.clear();
        for ((kind, stream), (_, proxied)) in streams.iter().zip(proxied) {
            println!("{kind:<32}{stream:>12.1}{proxied:>12.1}");
            // Less than one round trip more, or a quarter of what a large
            // body takes.
            let most = stream + f64::max(0.9, stream / 4.0);
            if *proxied > most {
                too_much.push(format!("{kind}: {proxied:.1}, not {stream:.1}"));
            }
        }
        if too_much.is_empty() {
            return;
        }
        least = Some(now);
    }
    panic!("{too_much:?}");
}
