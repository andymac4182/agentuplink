//! TRIAL, not for `main`: how long a machine takes to open, three ways.
//!
//! `opening HOST FRONT_PORT RELAY_PORT CA_PEM INVITE ROUNDS NEAR_MS FAR_MS`
//!
//! The delay line passes bytes late but accepts at once, so a round trip is
//! added for each TCP connection.

use std::{
    error::Error,
    sync::Arc,
    time::{Duration, Instant},
};

use http_body_util::BodyExt;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use tokio::net::TcpStream;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tunnel_sealed::{
    Invite, PATH,
    app::{self, AppKey, Connection},
    link,
};

type Failure = Box<dyn Error + Send + Sync>;

async fn first(mut app: Connection, host: &str) -> Result<Connection, Failure> {
    app.http.ready().await?;
    let request = http::Request::get(format!("https://{host}/bytes/100")).body(app::empty())?;
    let answer = app.http.send_request(request).await?;
    assert!(answer.status().is_success());
    answer.into_body().collect().await?;
    Ok(app)
}

#[tokio::main]
async fn main() -> Result<(), Failure> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (host, front, relay) = (a[0].clone(), a[1].parse::<u16>()?, a[2].parse::<u16>()?);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(&a[3])?)?;
    let tls = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls));
    let invite = Invite::decode(&a[4])?;
    let (rounds, near, far) = (
        a[5].parse::<usize>()?,
        a[6].parse::<u64>()?,
        a[7].parse::<u64>()?,
    );
    let trip = |one_way: u64| tokio::time::sleep(Duration::from_millis(2 * one_way));
    let key = AppKey::generate()?;
    let outer = || async {
        trip(near).await;
        let tcp = TcpStream::connect(("127.0.0.1", front)).await?;
        tcp.set_nodelay(true)?;
        Ok::<_, Failure>(
            tls.connect(ServerName::try_from(host.clone())?, tcp)
                .await?,
        )
    };
    let sealed = |invite: Option<Invite>| {
        let (host, key, machine, outer) = (
            host.clone(),
            &key,
            Invite::decode(&a[4]).unwrap().machine,
            outer(),
        );
        async move {
            let request = format!("wss://{host}{PATH}").into_client_request()?;
            let started = Instant::now();
            let outer = outer.await?;
            let tls = started.elapsed();
            let (socket, _) =
                tokio_tungstenite::client_async_with_config(request, outer, Some(link::limits()))
                    .await?;
            let opened = started.elapsed();
            let invite = invite.as_ref().map(|invite| (invite, "Trial"));
            let app = app::connect(link::stream(socket), machine, key, invite, None).await?;
            let connected = started.elapsed();
            let app = first(app, &host).await?;
            eprintln!(
                "tls {tls:?} websocket {opened:?} sealed {connected:?} answer {:?}",
                started.elapsed()
            );
            Ok::<_, Failure>(app)
        }
    };
    sealed(Some(invite.clone())).await?;
    let mut times = [Vec::new(), Vec::new(), Vec::new()];
    for _ in 0..rounds {
        // Longer than the relay keeps a stream to a service.
        tokio::time::sleep(Duration::from_millis(4500)).await;
        let started = Instant::now();
        let (mut http, connection) =
            hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(outer().await?))
                .await?;
        tokio::spawn(connection);
        let request = http::Request::get("/bytes/100")
            .header("host", &host)
            .body(app::empty())?;
        let answer = http.send_request(request).await?;
        assert!(answer.status().is_success());
        answer.into_body().collect().await?;
        times[0].push(started.elapsed());
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = Instant::now();
        sealed(None).await?;
        times[1].push(started.elapsed());
        tokio::time::sleep(Duration::from_millis(500)).await;
        let started = Instant::now();
        trip(near + far).await;
        let tcp = TcpStream::connect(("127.0.0.1", relay)).await?;
        tcp.set_nodelay(true)?;
        first(
            app::connect(tcp, invite.machine, &key, None, Some(&host)).await?,
            &host,
        )
        .await?;
        times[2].push(started.elapsed());
    }
    for (name, mut times) in ["today", "sealed inside", "sealed direct"]
        .into_iter()
        .zip(times)
    {
        times.sort();
        println!("{name}: {:?} of {:?}", times[times.len() / 2], times);
    }
    Ok(())
}
