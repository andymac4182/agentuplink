//! Which of the relay's lanes to Redis go over `redis-transport`: read from
//! `redis_transport` at the start, and again when the operator asks.

use std::path::Path;

use tunnel_catalog::{RedisCatalog, RedisTransport};

use crate::ServeConfig;

/// Have the lanes go where the configuration says, and return the line for
/// the log.  A lane that can't change stays where it is and goes on serving,
/// so this never ends a relay.
pub async fn use_configured(catalog: &RedisCatalog, which: RedisTransport) -> String {
    match catalog.use_transport(which).await {
        Ok(()) => {
            // Sample after every lane has answered. The separate fallback
            // notification can still be pending, even after a successful repair.
            let fallbacks = *catalog.lanes_gone_back().borrow();
            format!(
                "tunnel-relay: Redis transport in use: {} fallbacks={fallbacks}",
                name(which)
            )
        }
        Err(error) => format!(
            "tunnel-relay: Redis transport {} is not in use on every lane it is for: {error}; those stay as they were. Send SIGHUP to try again",
            name(which)
        ),
    }
}

/// Read the file again and use what it says now.  Nothing else in it is
/// looked at, but all of it has to be valid.
pub async fn read_again(catalog: &RedisCatalog, path: &Path) -> String {
    let config = std::fs::read_to_string(path)
        .map_err(|error| error.kind().to_string())
        .and_then(|text| ServeConfig::parse(&text).map_err(|error| error.to_string()));
    match config {
        Ok(config) => use_configured(catalog, config.redis_transport()).await,
        Err(error) => {
            format!("tunnel-relay: Redis transport unchanged; the configuration has: {error}")
        }
    }
}

fn name(which: RedisTransport) -> &'static str {
    match which {
        RedisTransport::Off => "off",
        RedisTransport::Maintenance => "maintenance",
        RedisTransport::Authorization => "authorization",
    }
}
