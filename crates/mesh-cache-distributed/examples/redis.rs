//! Use a disposable Redis on loopback. This example creates and deletes one test key.
use meshmallow_cache_distributed::{
    MemoryStore, Store,
    layers::{Layered, Limits},
    redis::RedisStore,
};
use std::{net::SocketAddr, time::Duration};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let address: SocketAddr = std::env::var("REDIS_TWIN_TEST_ADDRESS")?.parse()?;
    if !address.ip().is_loopback() {
        return Err("run the example against a disposable loopback Redis".into());
    }
    let io = tokio::net::TcpStream::connect(address).await?;
    io.set_nodelay(true)?;
    let shared = redis_transport::share_verified(io, redis_transport::SharedConfig::default());
    let redis = RedisStore::new(shared, b"mesh-cache-example", 128, 4096)?;
    let cache = Layered::new(
        MemoryStore::new(64, 8, 64 * 1024)?,
        redis,
        Limits {
            max_key_bytes: 128,
            ..Limits::default()
        },
    )?;
    let key = format!("thumbnail/{}", std::process::id());
    let key = key.as_bytes();
    cache
        .put(key, b"demo\0value", Duration::from_secs(10))
        .await?;
    let hit = cache.get(key).await?.expect("missing Redis test value");
    assert_eq!(hit.value.as_ref(), b"demo\0value");
    cache.invalidate(key).await?;
    assert!(cache.get(key).await?.is_none());
    Ok(())
}
