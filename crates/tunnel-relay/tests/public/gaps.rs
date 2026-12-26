//! The relay loses Redis for a while; Redis itself, and whoever revokes a
//! device in it, does not (M6-C905, M6-C906).

use std::time::{Duration, Instant};

use http::{Request, StatusCode};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};
use tunnel_exit_node::connector::Event;

use super::{
    addresses,
    failures::{Gate, Redis, until_redis_answers},
    support::{Connector, DOMAIN, Deployment, Host},
};

/// Answers `/drip` with a byte each 50 ms and no end, and the rest at once.
async fn service(listener: TcpListener) {
    while let Ok((mut socket, _)) = listener.accept().await {
        tokio::spawn(async move {
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let Ok(byte) = socket.read_u8().await else {
                    return;
                };
                head.push(byte);
            }
            if !head.starts_with(b"GET /drip") {
                let answer = b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\nconnection: close\r\n\r\nok";
                let _ = socket.write_all(answer).await;
                return;
            }
            let start = b"HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\n\r\n";
            let _ = socket.write_all(start).await;
            while socket.write_all(b"1\r\n.\r\n").await.is_ok() {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        });
    }
}

struct Bed {
    deployment: Deployment,
    gate: Gate,
    host: Host,
    running: Connector,
    serving: tokio::task::JoinHandle<()>,
}

impl Bed {
    async fn new() -> Self {
        let mut deployment = addresses::start().await;
        let gate = Gate::before(&mut deployment).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let home = deployment.tenant("home");
        let mut host = Host::start(&home.relay_url).await;
        host.port = listener.local_addr().expect("address").port();
        let serving = tokio::spawn(service(listener));
        let asked = ("site", "service", None);
        let (token, _) = addresses::join(&home, &host, asked, ("ann", "yes"))
            .await
            .expect("an address");
        let running = deployment.connect_host(&token);
        running.ready().await;
        let bed = Self {
            deployment,
            gate,
            host,
            running,
            serving,
        };
        assert_eq!(bed.ask().await, StatusCode::OK);
        bed
    }

    async fn ask(&self) -> StatusCode {
        let home = self.deployment.tenant("home");
        home.at("site", Request::get("/")).await.status
    }

    /// An open download, some way in.
    async fn drip(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
        let name = format!("site--home.{DOMAIN}");
        let mut stream = self.deployment.dial(&name).await;
        let request = format!("GET /drip HTTP/1.1\r\nhost: {name}\r\n\r\n");
        stream.write_all(request.as_bytes()).await.expect("ask");
        let mut chunk = [0; 1024];
        let mut read = 0;
        while read < 300 {
            read += stream.read(&mut chunk).await.expect("it drips");
        }
        stream
    }

    /// Whether the machine lost its session since the last look.
    fn lost(&mut self) -> bool {
        let mut lost = false;
        while let Ok(event) = self.running.events.try_recv() {
            lost |= matches!(event, Event::Disconnected { .. } | Event::Rejected { .. });
        }
        lost
    }

    async fn stop(self) {
        self.running.stop().await;
        self.serving.abort();
        self.host.stop();
        self.deployment.stop().await;
    }
}

/// An open download ends in a long gap, and is not stretched by it. The
/// machine keeps its session, so the next request needs no new one.
async fn a_machine_in_use_outlives(gap: Redis) {
    let mut bed = Bed::new().await;
    let mut stream = bed.drip().await;
    let mut chunk = [0; 1024];
    assert!(!bed.lost());
    bed.gate.set(gap);
    let since = Instant::now();
    let end = tokio::time::timeout(Duration::from_secs(5), async {
        while stream.read(&mut chunk).await.is_ok_and(|read| read > 0) {}
    });
    end.await.expect("the download ends with its permission");
    assert!(since.elapsed() < Duration::from_millis(3_600));
    tokio::time::sleep_until((since + Duration::from_secs(5)).into()).await;
    bed.gate.set(Redis::Answers);
    until_redis_answers(&bed.deployment.tenant("home")).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(bed.ask().await, StatusCode::OK);
    assert!(!bed.lost(), "the session outlives the gap");
    bed.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_in_use_outlives_a_redis_that_goes_away() {
    a_machine_in_use_outlives(Redis::Gone).await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_in_use_outlives_a_redis_that_falls_silent() {
    a_machine_in_use_outlives(Redis::Silent).await;
}

/// The worst moment: only the relay has lost Redis, and the machine loses its
/// address there. The first answer ends it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_revoked_in_the_gap_ends_with_the_first_answer() {
    tokio::join!(
        a_machine_revoked_in(Redis::Gone, 3),
        a_machine_revoked_in(Redis::Silent, 1),
        a_machine_revoked_in(Redis::Silent, 3),
        a_machine_revoked_in(Redis::Silent, 10),
    );
}

async fn a_machine_revoked_in(gap: Redis, seconds: u64) {
    let mut bed = Bed::new().await;
    assert!(!bed.lost());
    bed.gate.set(gap);
    let gone = Instant::now();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let ended = bed.deployment.operator.end_address("home", "site").await;
    ended.expect("end the address");
    tokio::time::sleep_until((gone + Duration::from_secs(seconds)).into()).await;
    bed.gate.set(Redis::Answers);
    let since = Instant::now();
    while !bed.lost() {
        assert!(
            since.elapsed() < Duration::from_millis(2_500),
            "{gap:?} for {seconds} s"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    println!(
        "{gap:?} for {seconds} s: ended {:?} after it",
        since.elapsed()
    );
    assert_ne!(bed.ask().await, StatusCode::OK);
    bed.serving.abort();
    bed.host.stop();
}

/// As above, and Redis stays away for the relay. What the machine can still
/// do then: finish what its last permission covers, and hold a connection
/// that nothing new goes over, for as long as its lease.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "requires TUNNEL_CATALOG_REDIS_URL Redis primary fixture"]
async fn a_machine_revoked_while_redis_stays_away_ends_with_its_lease() {
    for gap in [Redis::Gone, Redis::Silent] {
        let mut bed = Bed::new().await;
        let mut stream = bed.drip().await;
        assert!(!bed.lost());
        bed.gate.set(gap);
        let ended = bed.deployment.operator.end_address("home", "site").await;
        ended.expect("end the address");
        let since = Instant::now();
        let mut chunk = [0; 1024];
        let end = tokio::time::timeout(Duration::from_millis(3_500), async {
            while stream.read(&mut chunk).await.is_ok_and(|read| read > 0) {}
        });
        end.await.expect("the download ends with its permission");
        let download = since.elapsed();
        let mut asked = 0;
        while !bed.lost() {
            assert!(since.elapsed() < Duration::from_millis(31_500));
            assert_ne!(bed.ask().await, StatusCode::OK, "nothing new gets in");
            asked += 1;
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(asked > 0);
        println!(
            "{gap:?}: download {download:?}, session {:?}",
            since.elapsed()
        );
        bed.serving.abort();
        bed.host.stop();
    }
}
