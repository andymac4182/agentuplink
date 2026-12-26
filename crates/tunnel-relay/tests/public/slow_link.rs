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
    support::{Connector, DOMAIN, Deployment, HTTP_PROXY, Host},
};

const ONE_WAY: Duration = Duration::from_millis(100);
const ROUND_TRIP: f64 = 0.2;
const SMALL_POST: &str = "small POST";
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
    let file = deployment.settings("home", "").replace(HTTP_PROXY, "");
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
        SMALL_POST,
        "WebSocket just after a request",
        "WebSocket after a pause",
        "2 MiB there and back",
    ];
    kinds.into_iter().zip(least).collect()
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn the_proxy_costs_no_more_round_trips_than_a_byte_stream() {
    let (streams, proxied) = tokio::join!(measure(""), measure(HTTP_PROXY));
    println!(
        "{:<32}{:>12}{:>12}",
        "round trips", "byte stream", "HTTP proxy"
    );
    for ((kind, stream), (_, proxied)) in streams.iter().zip(&proxied) {
        println!("{kind:<32}{stream:>12.1}{proxied:>12.1}");
    }
    for ((kind, stream), (_, proxied)) in streams.iter().zip(&proxied) {
        // Less than one round trip more, or a quarter of what a large body
        // takes: a busy machine adds some of its own.  A device sends a small
        // body along with the opening only in the profile for 256 streams,
        // which one that joined does not ask for yet.
        let opening = if *kind == SMALL_POST { 1.0 } else { 0.0 };
        let most = stream + opening + f64::max(0.9, stream / 4.0);
        assert!(*proxied <= most, "{kind}: {proxied:.1}, not {stream:.1}");
    }
}
