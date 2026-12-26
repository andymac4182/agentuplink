// hard-machine STATE SERVICE_PORT: serves on a port of its own, prints it, and
// answers "invite" on stdin with a link's parts and "apps" with their count.
use std::{io::BufRead, sync::Arc, time::Duration};
use tunnel_connector::LoopbackOrigin;
use tunnel_sealed::{Machine, Store};
#[tokio::main]
async fn main() {
    let a: Vec<String> = std::env::args().collect();
    let store = Store::in_state(std::path::Path::new(&a[1]));
    let origin = LoopbackOrigin::new("127.0.0.1", a[2].parse().unwrap()).unwrap();
    let machine = Arc::new(Machine::open(store.clone(), origin, |_| {}).unwrap());
    let host = a[3].clone();
    machine.at(&host).await.unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    println!("port {}", l.local_addr().unwrap().port());
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let _ = s.set_nodelay(true);
            let (m, h) = (machine.clone(), host.clone());
            tokio::spawn(async move {
                let e = m.serve_websocket(s, &h).await;
                eprintln!("{e:?}");
            });
        }
    });
    tokio::task::spawn_blocking(move || {
        for line in std::io::stdin().lock().lines() {
            match line.unwrap().as_str() {
                "invite" => {
                    let i = store.invite(Duration::from_secs(600)).unwrap().unwrap();
                    println!("invite {}", i.encode());
                }
                "apps" => println!("apps {}", store.approved().unwrap().len()),
                _ => {}
            }
        }
    })
    .await
    .unwrap();
}
