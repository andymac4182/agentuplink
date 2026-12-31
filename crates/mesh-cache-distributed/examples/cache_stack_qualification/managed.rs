//! Independent managed owners share only the scenario's disposable Redis process.

use super::READERS;
use mesh_test_support::redis_process::RedisProcess;
use meshmallow_cache_distributed::{
    Store,
    redis::{RedisError, RedisStore, TransportError},
};
use redis_transport::{
    ConnectConfig, Dial, Error as RedisTransportError, Factory, Fresh, Login, Owner, OwnerConfig,
    OwnerStats, Request, Value, Verify,
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpStream,
    time::{self, Instant},
};

pub(super) fn managed_owner(address: SocketAddr) -> Owner {
    let factory = Arc::new(Factory::new(
        RedisDialer { address },
        Login::default(),
        RedisPing,
        ConnectConfig::default(),
    ));
    Owner::new(
        factory,
        OwnerConfig {
            lanes: 1,
            waiting: READERS,
            ..OwnerConfig::default()
        },
    )
}

pub(super) async fn managed_store_round_trip(
    store: &RedisStore,
    key: &[u8],
    value: &[u8],
) -> Result<(bool, bool), String> {
    store
        .put(key, value, Duration::from_secs(30))
        .await
        .map_err(|error| error.to_string())?;
    let hit = store
        .get(key)
        .await
        .map_err(|error| error.to_string())?
        .is_some_and(|hit| hit.value.as_ref() == value);
    store
        .invalidate(key)
        .await
        .map_err(|error| error.to_string())?;
    let invalidated = store
        .get(key)
        .await
        .map_err(|error| error.to_string())?
        .is_none();
    Ok((hit, invalidated))
}

struct RedisDialer {
    address: SocketAddr,
}

impl Dial for RedisDialer {
    type Stream = TcpStream;

    async fn dial(&self, deadline: Instant) -> Result<Self::Stream, RedisTransportError> {
        time::timeout_at(deadline, TcpStream::connect(self.address))
            .await
            .map_err(|_| RedisTransportError::refused("loopback Redis dial deadline elapsed"))?
            .map_err(|_| RedisTransportError::refused("loopback Redis dial failed"))
    }
}

struct RedisPing;

impl Verify for RedisPing {
    type Identity = ();

    async fn verify(&self, connection: &mut Fresh<'_>) -> Result<(), RedisTransportError> {
        match connection.run(Request::new("PING")).await?.value() {
            Value::Status(b"PONG") => Ok(()),
            _ => Err(RedisTransportError::refused(
                "loopback Redis did not answer PONG",
            )),
        }
    }
}

// A stopped server stays down throughout the disk read. The same owners
// and stores must then recover, including the one whose engine was drained.
pub(super) struct Outage<'a> {
    redis: &'a mut RedisProcess,
    owners: &'a [Owner; 2],
    before: [OwnerStats; 2],
    stores: [RedisStore; 2],
    pid: u32,
    started: Instant,
    outcome: OutageOutcome,
}

#[derive(Clone, Copy, Default)]
pub(super) struct OutageOutcome {
    pub(super) unavailable: bool,
    pub(super) reads_failed: bool,
    pub(super) bounded: bool,
    pub(super) restarted: bool,
    pub(super) round_trips: bool,
    pub(super) recoveries: [u64; 2],
    pub(super) new_connections: [u64; 2],
    pub(super) read_ms: u128,
    pub(super) outage_ms: u128,
}

impl OutageOutcome {
    pub(super) fn both_recovered(&self) -> bool {
        self.restarted
            && self
                .recoveries
                .iter()
                .chain(&self.new_connections)
                .all(|&n| n > 0)
    }
}

impl<'a> Outage<'a> {
    pub(super) async fn begin(
        redis: &'a mut RedisProcess,
        owners: &'a [Owner; 2],
    ) -> Result<Self, String> {
        let store = |owner: &Owner| {
            RedisStore::with_owner(owner.clone(), b"cache-stack-outage-v1", 128, 1024)
                .map_err(|error| error.to_string())
        };
        let stores = [store(&owners[0])?, store(&owners[1])?];
        let before = owners.each_ref().map(Owner::stats);
        let pid = redis.pid().ok_or("owned Redis was already stopped")?;
        let started = Instant::now();
        redis
            .stop()
            .map_err(|error| format!("stop owned Redis: {error}"))?;
        let unavailable = redis.pid().is_none()
            && time::timeout(
                Duration::from_millis(250),
                TcpStream::connect(redis.address()),
            )
            .await
            .is_ok_and(|r| r.is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused));
        let read_started = Instant::now();
        let reads = time::timeout(Duration::from_secs(3), async {
            tokio::join!(stores[0].get(b"probe-a"), stores[1].get(b"probe-b"))
        })
        .await;
        let transport_failure = |result| {
            matches!(
                result,
                Err(RedisError::Transport(
                    TransportError::NotDispatched | TransportError::OutcomeUnknown
                ))
            )
        };
        let outcome = OutageOutcome {
            unavailable,
            bounded: reads.is_ok(),
            reads_failed: reads.is_ok_and(|(a, b)| transport_failure(a) && transport_failure(b)),
            read_ms: read_started.elapsed().as_millis(),
            ..OutageOutcome::default()
        };
        Ok(Self {
            redis,
            owners,
            before,
            stores,
            pid,
            started,
            outcome,
        })
    }

    pub(super) async fn recover(mut self) -> Result<OutageOutcome, String> {
        let pid = self
            .redis
            .resume()
            .map_err(|error| format!("resume owned Redis: {error}"))?;
        self.outcome.outage_ms = self.started.elapsed().as_millis();
        self.outcome.restarted = pid != self.pid && self.redis.pid() == Some(pid);
        let round_trips = time::timeout(Duration::from_secs(10), async {
            tokio::join!(
                managed_store_round_trip(&self.stores[0], b"probe-a", b"healthy-a"),
                managed_store_round_trip(&self.stores[1], b"probe-b", b"healthy-b"),
            )
        })
        .await;
        self.outcome.round_trips = matches!(round_trips, Ok((Ok((true, true)), Ok((true, true)))));
        for (i, owner) in self.owners.iter().enumerate() {
            let after = owner.stats();
            self.outcome.new_connections[i] =
                after.connections.saturating_sub(self.before[i].connections);
            self.outcome.recoveries[i] = after.recoveries.saturating_sub(self.before[i].recoveries);
        }
        Ok(self.outcome)
    }
}
