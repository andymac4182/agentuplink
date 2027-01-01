//! A cluster name is a routing hint inside an existing membership domain.
//! There is no second roster, owner record, or trust store.

use std::sync::Arc;

use http::{StatusCode, request::Parts};

use super::ClusterRelay;
use crate::peer_tunnel::PeerTunnelOptions;

/// Groups relays that can dial one another directly. The cluster and
/// instance names form the certified peer ID, so publication, expiry and
/// removal are atomic with the ordinary peer registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCluster(String);

fn component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 63
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn split(id: &str) -> Result<(&str, &str), &'static str> {
    id.split_once('.')
        .filter(|(zone, member)| component(zone) && component(member))
        .ok_or("invalid scoped relay identity")
}

impl PeerCluster {
    /// Each component is 1–63 ASCII letters, digits, underscores or hyphens.
    ///
    /// # Errors
    /// Reject empty, ambiguous, oversized or non-ASCII names.
    pub fn new(name: &str) -> Result<Self, &'static str> {
        if !component(name) {
            return Err("invalid peer cluster");
        }
        Ok(Self(name.to_owned()))
    }

    /// Create the node ID for use in the embedded cluster builder.
    ///
    /// # Errors
    /// Reject invalid instance names.
    pub fn node_id(&self, instance: &str) -> Result<String, &'static str> {
        if !component(instance) {
            return Err("invalid peer instance");
        }
        Ok(format!("{}.{instance}", self.0))
    }

    /// Resolve a verified member's cluster. Only an explicit `Ok(None)`
    /// permits direct TCP. Resolve remote names using a trusted host policy
    /// before supplying any credentials.
    ///
    /// # Errors
    /// Reject unscoped or malformed identities, including extra separators.
    pub fn remote<'a>(&self, id: &'a str) -> Result<Option<&'a str>, &'static str> {
        let (cluster, _) = split(id)?;
        Ok((cluster != self.0).then_some(cluster))
    }
}

impl ClusterRelay {
    /// Accept upgrades for this relay or another member of its local cluster.
    /// Resolve the exact target from the same verified, unexpired directory
    /// used by ordinary peer dials. The owner checks mTLS, boot fences and
    /// request authorization.
    ///
    /// # Errors
    /// Reject if local membership is unavailable or the local node ID was
    /// not constructed with [PeerCluster::node_id].
    pub fn cluster_peer_tunnel(
        &self,
        authorize: impl Fn(&Parts) -> Result<(), StatusCode> + Send + Sync + 'static,
    ) -> Result<PeerTunnelOptions, &'static str> {
        let membership = Arc::clone(&self.membership_runtime);
        let local = membership
            .local_peer_identity()
            .ok_or("missing local peer identity")?;
        let cluster = PeerCluster::new(split(&local.node_id)?.0)?;
        Ok(PeerTunnelOptions::new(authorize, move |target| {
            let endpoint = (cluster.remote(&target) == Ok(None))
                .then(|| {
                    membership
                        .verified_peer_route_targets()
                        .into_iter()
                        .find(|peer| peer.node_id() == target)
                        .and_then(|peer| peer.peer_endpoint().parse().ok())
                })
                .flatten();
            async move { endpoint.ok_or(StatusCode::FORBIDDEN) }
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cluster_names_never_fall_back_to_direct_on_invalid_input() {
        let pool = PeerCluster::new("green").unwrap();
        let own = pool.node_id("n1").unwrap();
        assert_eq!(pool.remote(&own), Ok(None));
        assert_eq!(pool.remote("green.n2"), Ok(None));
        assert_eq!(pool.remote("green2.n2"), Ok(Some("green2")));
        assert_eq!(pool.remote("blue.n1"), Ok(Some("blue")));
        for bad in [
            "",
            "node",
            "green.",
            ".n2",
            "green.n.2",
            "green.n2:80",
            "green.n/2",
            "green.\nn",
            "green.☃",
            &"x".repeat(64),
        ] {
            assert!(pool.remote(bad).is_err(), "{bad:?}");
        }
        for bad in ["", "local.pool", "x@y", &"x".repeat(64)] {
            assert!(PeerCluster::new(bad).is_err());
            assert!(pool.node_id(bad).is_err());
        }
    }
}
