//! How much one client, account or host may hold at once.
//!
//! The relay under the edge carries a fixed number of streams for everyone,
//! and anyone who knows a host name can open one.  Each holder counts
//! against every share it is part of, so no single one can use up what the
//! others need.

use std::{
    collections::HashMap,
    fmt,
    net::{IpAddr, Ipv6Addr},
    sync::Arc,
    time::Duration,
};

use axum::{body::Body, response::Response};
use http_body_util::BodyExt;
use tokio::{sync::watch, time::Instant};
use uuid::Uuid;

/// Streams for clients of the edge, of the relay's 512.  The rest is for
/// idle connections and for the server's own requests to hosts.
const PUBLIC: usize = 384;
const PER_ACCOUNT: usize = 128;
/// Of the 64 streams a host takes.
const PER_TUNNEL: usize = 48;
const PER_CLIENT: usize = 96;
/// One client leaves a host's other clients some room.
const PER_CLIENT_AND_TUNNEL: usize = 32;
const CONNECTIONS_PER_CLIENT: usize = 256;

/// Sockets that have not proved a key yet, of the relay's 32: a network a
/// connector enrolled from, and every other network together.
const SOCKETS_PER_KNOWN: usize = 16;
const SOCKETS_OF_OTHERS: usize = 8;
/// The relay closes a socket that takes longer to prove its key.
const PROOF_TIME: Duration = Duration::from_secs(10);
/// Longer than any session goes without a new data socket.
const KNOWN_FOR: Duration = Duration::from_secs(60 * 60);

/// One IPv4 address or one IPv6 /64: what one sender has.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct Network(IpAddr);

impl Network {
    pub(crate) fn of(client: IpAddr) -> Self {
        Self(match client.to_canonical() {
            IpAddr::V6(address) => {
                let [a, b, c, d, ..] = address.segments();
                Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0).into()
            }
            address @ IpAddr::V4(_) => address,
        })
    }
}

impl fmt::Display for Network {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
enum Share {
    Public,
    Account(Arc<str>),
    Tunnel(Uuid),
    Client(Network),
    ClientOfTunnel(Network, Uuid),
    Connections(Network),
    /// `None` is every network no connector enrolled from.
    Sockets(Option<Network>),
}

#[derive(Debug)]
struct Counts(watch::Sender<HashMap<Share, usize>>);

/// Given back when dropped.
#[derive(Debug)]
pub(crate) struct Held {
    counts: Arc<Counts>,
    shares: Vec<Share>,
}

impl Held {
    /// Hold on until a response's body has ended.
    pub(crate) fn until_sent(self, response: Response) -> Response {
        response.map(|body| {
            Body::new(body.map_frame(move |frame| {
                let _held = &self;
                frame
            }))
        })
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.counts.0.send_modify(|counts| {
            for share in &self.shares {
                if let Some(count) = counts.get_mut(share) {
                    *count -= 1;
                    if *count == 0 {
                        counts.remove(share);
                    }
                }
            }
        });
    }
}

pub(crate) struct Shares {
    counts: Arc<Counts>,
    /// Networks with a connector, and when it was last heard of.
    known: watch::Sender<HashMap<Network, Instant>>,
}

impl Shares {
    pub(crate) fn new() -> Self {
        Self {
            counts: Arc::new(Counts(watch::Sender::new(HashMap::new()))),
            known: watch::Sender::new(HashMap::new()),
        }
    }

    /// Take one of each, or nothing.
    fn take(&self, wanted: Vec<(Share, usize)>) -> Option<Held> {
        let taken = self.counts.0.send_if_modified(|counts| {
            let fits = wanted
                .iter()
                .all(|(share, most)| counts.get(share).is_none_or(|count| count < most));
            if fits {
                for (share, _) in &wanted {
                    *counts.entry(share.clone()).or_default() += 1;
                }
            }
            fits
        });
        taken.then(|| Held {
            counts: self.counts.clone(),
            shares: wanted.into_iter().map(|(share, _)| share).collect(),
        })
    }

    /// One request of a client to a host, WebSockets included.
    pub(crate) fn stream(&self, client: IpAddr, account: &str, tunnel: Uuid) -> Option<Held> {
        let client = Network::of(client);
        self.take(vec![
            (Share::Public, PUBLIC),
            (Share::Account(account.into()), PER_ACCOUNT),
            (Share::Tunnel(tunnel), PER_TUNNEL),
            (Share::Client(client), PER_CLIENT),
            (Share::ClientOfTunnel(client, tunnel), PER_CLIENT_AND_TUNNEL),
        ])
    }

    pub(crate) fn connection(&self, peer: IpAddr) -> Option<Held> {
        self.take(vec![(
            Share::Connections(Network::of(peer)),
            CONNECTIONS_PER_CLIENT,
        )])
    }

    /// A connector proved its secret from this address.
    pub(crate) fn enrolled(&self, client: IpAddr) {
        self.known.send_modify(|known| {
            known.retain(|_, heard| heard.elapsed() < KNOWN_FOR);
            known.insert(Network::of(client), Instant::now());
        });
    }

    /// Whether a connector's socket may start to prove its key.
    pub(crate) fn device_socket(&self, client: IpAddr) -> bool {
        let network = Network::of(client);
        let known = self.known.send_if_modified(|known| {
            known
                .get_mut(&network)
                .filter(|heard| heard.elapsed() < KNOWN_FOR)
                .map(|heard| *heard = Instant::now())
                .is_some()
        });
        let share = if known {
            (Share::Sockets(Some(network)), SOCKETS_PER_KNOWN)
        } else {
            (Share::Sockets(None), SOCKETS_OF_OTHERS)
        };
        let Some(held) = self.take(vec![share]) else {
            return false;
        };
        tokio::spawn(async move {
            tokio::time::sleep(PROOF_TIME).await;
            drop(held);
        });
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn one_household_is_one_network() {
        let network = |text| Network::of(ip(text));
        assert_eq!(network("::ffff:203.0.113.9"), network("203.0.113.9"));
        assert_eq!(network("2001:db8:1:2::1"), network("2001:db8:1:2:ffff::9"));
        assert_ne!(network("2001:db8:1:2::1"), network("2001:db8:1:3::1"));
    }

    #[test]
    fn one_client_leaves_a_host_and_the_server_room() {
        let shares = Shares::new();
        let (one, two) = (Uuid::new_v4(), Uuid::new_v4());
        let take = |client, account, tunnel| shares.stream(ip(client), account, tunnel);
        let mut held: Vec<_> = (0..PER_CLIENT_AND_TUNNEL)
            .map(|_| take("203.0.113.9", "ann", one).unwrap())
            .collect();
        assert!(take("203.0.113.9", "ann", one).is_none());
        // Another client of the same host, up to what the host has.
        held.extend(
            (PER_CLIENT_AND_TUNNEL..PER_TUNNEL).map(|_| take("203.0.113.8", "ann", one).unwrap()),
        );
        assert!(take("203.0.113.8", "ann", one).is_none());
        assert!(take("203.0.113.8", "bob", two).is_some());
        // A refusal takes nothing, and what is dropped is free again.
        drop(held);
        assert!(shares.counts.0.borrow().is_empty());
        assert!(take("203.0.113.9", "ann", one).is_some());
    }

    #[tokio::test(start_paused = true)]
    async fn strangers_cannot_take_the_sockets_of_connectors() {
        let shares = Shares::new();
        for _ in 0..SOCKETS_OF_OTHERS {
            assert!(shares.device_socket(ip("203.0.113.1")));
        }
        assert!(!shares.device_socket(ip("203.0.113.2")));
        shares.enrolled(ip("203.0.113.3"));
        assert!(shares.device_socket(ip("203.0.113.3")));
        tokio::time::sleep(PROOF_TIME * 2).await;
        assert!(shares.device_socket(ip("203.0.113.2")));
    }
}
