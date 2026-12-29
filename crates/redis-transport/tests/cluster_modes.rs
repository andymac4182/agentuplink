//! Connection modes against an owned one-node loopback Redis Cluster.
//!
//! `cargo test --locked -p redis-transport --test cluster_modes -- --ignored`

#[path = "support/disposable.rs"]
#[allow(dead_code)]
mod disposable;
#[path = "support/owned.rs"]
#[allow(dead_code)]
mod owned;

use owned::OwnedEndpoint;

use std::time::Duration;

use disposable::{Owner, Redis};
use redis_transport::{self, ConnectConfig, Error, Factory, Fresh, Login, Request, Value, Verify};
use tokio::time::Instant;

struct CheckCluster(Owner);

impl Verify for CheckCluster {
    type Identity = String;

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<Self::Identity, Error> {
        owned::child_run(&self.0, connection).await
    }
}

fn factory(server: &Redis) -> Factory<CheckCluster, OwnedEndpoint> {
    Factory::new(
        OwnedEndpoint {
            owner: server.owner.clone(),
            endpoint: server.plain(),
        },
        Login::default(),
        CheckCluster(server.owner.clone()),
        ConnectConfig::default(),
    )
}

fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[tokio::test]
#[ignore = "requires redis-server"]
async fn asking_readonly_and_readwrite_work_on_an_owned_cluster_node() {
    let server = Redis::launch(
        &[
            "--cluster-enabled",
            "yes",
            "--cluster-announce-ip",
            "127.0.0.1",
        ],
        None,
    )
    .await;
    let mut connection = factory(&server)
        .connect_exclusive(deadline())
        .await
        .unwrap();
    let assigned = connection
        .run(
            Request::new("CLUSTER")
                .arg("ADDSLOTSRANGE")
                .arg("0")
                .arg("16383"),
            deadline(),
        )
        .await
        .unwrap();
    assert!(matches!(assigned.value(), Value::Status(b"OK")));

    let ready_by = Instant::now() + Duration::from_secs(6);
    loop {
        if Instant::now() >= ready_by {
            panic!("the owned Redis Cluster did not become ready");
        }
        match connection
            .run(Request::new("GET").arg("readiness"), ready_by)
            .await
        {
            Ok(reply) if matches!(reply.value(), Value::Null) => break,
            Err(error)
                if error.server().and_then(|server| server.code()) == Some("CLUSTERDOWN") =>
            {
                tokio::time::sleep(Duration::from_millis(30)).await;
            }
            other => panic!("unexpected slot readiness result: {other:?}"),
        }
    }

    let write = connection
        .asking(
            Request::new("SET").arg("{modes}:key").arg("before"),
            deadline(),
        )
        .await
        .unwrap();
    assert!(matches!(write.value(), Value::Status(b"OK")));
    assert!(matches!(
        connection.read_only(deadline()).await.unwrap().value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .run(Request::new("GET").arg("{modes}:key"), deadline())
            .await
            .unwrap()
            .value(),
        Value::Bulk(b"before")
    ));
    assert!(matches!(
        connection.read_write(deadline()).await.unwrap().value(),
        Value::Status(b"OK")
    ));
    assert!(matches!(
        connection
            .run(
                Request::new("SET").arg("{modes}:key").arg("after"),
                deadline()
            )
            .await
            .unwrap()
            .value(),
        Value::Status(b"OK")
    ));

    drop(connection);
    server.close().unwrap();
}
