//! A second kind of connection to the peers where it does better.
//!
//! On a short link that loses nothing, HTTP/2 needs less work than HTTP/3. On
//! any other, one lost packet holds up everything on its connection. So the
//! client's own connections stay as they are, and where [`PeerClient::go_nearby`]
//! says so there is another one beside them, for calls alone. What can last for
//! days never goes there, and neither does a call that would have to wait for
//! the connection.

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Weak, atomic::Ordering},
    time::Duration,
};

use tokio::{
    sync::{Semaphore, mpsc, oneshot, watch},
    time::{Instant, timeout_at},
};

use tokio_util::sync::CancellationToken;

use super::{
    ClientConnection, ConnectionHandleLease, PeerCarrier, PeerClient, PeerConnectionHandle,
    PeerDestination, PeerPoolShared, PeerTransportError, VerifyPinSnapshot, choice::Dialer,
    tcp::TcpDialer,
};

/// Leave four seconds of the relay's five-second readiness budget for
/// the next peer. This applies only to unfinished handshakes while full.
const SATURATED_HANDSHAKE_GRACE: Duration = Duration::from_secs(1);

/// In automatic mode one authenticated relay can arrive from different
/// endpoints over UDP and TCP. The accept loop owns this table. Pending TLS
/// handshakes already hold connection permits, so the queue is also bounded
/// by the configured connection count.
pub(super) struct Inbound {
    claims: mpsc::Receiver<Claim>,
    sender: mpsc::Sender<Claim>,
    nodes: HashMap<String, Arc<()>>,
    reserved: usize,
    saturated_until: Option<Instant>,
    unverified: CancellationToken,
}

struct Claim {
    node: String,
    reply: oneshot::Sender<Option<Arc<()>>>,
}

pub(super) struct Admission {
    sender: mpsc::Sender<Claim>,
    deadline: Instant,
    unverified: CancellationToken,
}

impl Inbound {
    pub(super) fn new(limits: &super::PeerTransportLimits) -> Self {
        let (sender, claims) = mpsc::channel(limits.max_connections);
        Self {
            claims,
            sender,
            nodes: HashMap::new(),
            reserved: limits.kept_back() - limits.for_successors(),
            saturated_until: None,
            unverified: CancellationToken::new(),
        }
    }

    /// An unverified extra may be using the last permit. In that case
    /// leave newcomers in the existing listener backlogs until the owner
    /// decides the claim and the task releases any refused permit. A full
    /// set of established links still rejects excess work immediately.
    pub(super) fn can_accept(&mut self, permits: &Semaphore, limit: usize) -> bool {
        let ready = permits.available_permits() != 0
            || self
                .nodes
                .values()
                .map(|links| Arc::strong_count(links) - 1)
                .sum::<usize>()
                == limit;
        if ready {
            self.saturated_until = None;
        } else {
            // Reaping tasks or processing another claim never restarts a
            // running deadline while every permit remains in use.
            self.saturated_until
                .get_or_insert_with(|| Instant::now() + SATURATED_HANDSHAKE_GRACE);
        }
        ready
    }

    pub(super) fn admission(&self, deadline: Instant) -> Admission {
        Admission {
            sender: self.sender.clone(),
            deadline,
            unverified: self.unverified.clone(),
        }
    }

    pub(super) async fn next(owner: &mut Option<Self>, permits: &Semaphore) {
        let Some(owner) = owner else {
            return std::future::pending().await;
        };
        let claim = match owner.saturated_until {
            None => owner.claims.recv().await,
            Some(deadline) => match timeout_at(deadline, owner.claims.recv()).await {
                Ok(claim) => claim,
                Err(_) => {
                    // Only establish() observes this token. Never cancel
                    // a verified session or an admitted stream here.
                    owner.saturated_until = None;
                    std::mem::take(&mut owner.unverified).cancel();
                    return;
                }
            },
        };
        let Some(Claim { node, reply }) = claim else {
            return;
        };
        // The table holds one reference. Each accepted connection holds
        // another for its lifetime, including when its request streams drain.
        owner.nodes.retain(|_, links| Arc::strong_count(links) > 1);
        let extra = owner.nodes.contains_key(&node);
        let admitted = (!extra || permits.available_permits() >= owner.reserved)
            .then(|| owner.nodes.entry(node).or_default().clone());
        let _ = reply.send(admitted);
    }
}

pub(super) async fn handshake_expired(admission: &Option<Admission>) {
    match admission {
        Some(admission) => admission.unverified.cancelled().await,
        None => std::future::pending().await,
    }
}

/// Called only after the certificate and the active pin have been verified,
/// before the first request can be admitted on either carrier.
pub(super) async fn admit(
    admission: Option<Admission>,
    node: &str,
) -> Result<Option<Arc<()>>, PeerTransportError> {
    let Some(admission) = admission else {
        return Ok(None);
    };
    let (reply, answer) = oneshot::channel();
    admission
        .sender
        .try_send(Claim {
            node: node.to_owned(),
            reply,
        })
        .map_err(|_| PeerTransportError::Capacity)?;
    let link = timeout_at(admission.deadline, answer)
        .await
        .map_err(|_| PeerTransportError::Timeout)?
        .map_err(|_| PeerTransportError::Cancelled)?
        .ok_or(PeerTransportError::Capacity)?;
    Ok(Some(link))
}

pub(super) struct Nearby {
    pub(super) client: PeerClient,
    /// Only the exact connection that passed the caller's check is eligible.
    /// A weak reference never keeps an idle or retired connection alive.
    peers: watch::Sender<HashMap<Peer, Weak<ClientConnection>>>,
}

type Peer = (SocketAddr, String);

fn peer(destination: &PeerDestination) -> Peer {
    (destination.address, destination.server_name.clone())
}

impl PeerClient {
    /// Be able to make connections over `carrier` beside this client's own
    /// ([`Self::go_nearby`]). Call this last: they get what the client has now.
    ///
    /// Both pools share the configured limit. A secondary cannot consume
    /// the reserve for new first links or their successors.
    ///
    /// # Errors
    /// `carrier` does not run over TCP, or the configuration cannot serve it.
    pub fn with_nearby(
        mut self,
        carrier: PeerCarrier,
        tls: rustls::ClientConfig,
    ) -> Result<Self, PeerTransportError> {
        let source = self.endpoint.local_addr().ok().map(|local| local.ip());
        let client = Self {
            dialers: Arc::new([Dialer::Tcp(TcpDialer::new(carrier, source, tls, true)?)]),
            secondary: true,
            state: PeerPoolShared::new(),
            cancel: self.cancel.child_token(),
            nearby: None,
            ..self.clone()
        };
        self.rotation_budget
            .get_or_init(|| Arc::new(Semaphore::new(self.limits.rotation_budget_size())));
        // A primary pool already waiting on commands has not armed its
        // automatic notification yet. If the command queue is full it is
        // already waking, so leave one coalesced wake-up for its next wait.
        if let Some(commands) = self.state.commands.get()
            && commands
                .try_send(super::PoolCommand::EnableReaping)
                .is_err()
        {
            self.state.reap.notify_one();
        }
        self.nearby = Some(Arc::new(Nearby {
            client,
            peers: watch::Sender::default(),
        }));
        Ok(self)
    }

    /// Whether a separate pool for short calls was explicitly enabled.
    #[must_use]
    pub fn has_nearby(&self) -> bool {
        self.nearby.is_some()
    }

    /// Check a candidate before directing new calls to it. The caller must
    /// confirm the destination's identity and health over this connection.
    /// A failed or timed-out check never publishes the candidate.
    ///
    /// # Errors
    /// The candidate did not connect or the caller did not approve it.
    pub async fn go_nearby<F, Fut>(
        &self,
        destination: &PeerDestination,
        check: F,
    ) -> Result<(), PeerTransportError>
    where
        F: FnOnce(PeerConnectionHandle) -> Fut,
        Fut: std::future::Future<Output = bool>,
    {
        let nearby = self
            .nearby
            .as_ref()
            .ok_or(PeerTransportError::InvalidLimits)?;
        let candidate = nearby.client.connect(destination.clone()).await?;
        // If all replacement permits are occupied, an approved predecessor
        // may keep serving existing streams. It cannot be a new selection.
        if self
            .local_identity
            .as_ref()
            .is_some_and(|key| key.generation() > candidate.inner.local_generation)
        {
            return Err(PeerTransportError::Capacity);
        }
        if !check(candidate.clone()).await {
            // A failed health stream does not authorize cancelling earlier
            // calls on a reused connection. Identity failures are handled by
            // the caller's authentication check.
            self.reject_selected_call(destination, candidate.incarnation());
            return Err(PeerTransportError::PolicyRejected);
        }
        let selected = Arc::downgrade(&candidate.inner);
        nearby.peers.send_modify(|peers| {
            peers.retain(|_, connection| connection.strong_count() > 0);
            peers.insert(peer(destination), selected);
        });
        Ok(())
    }

    /// Send the calls that begin from now on over the client's own connections
    /// again. Those under way end where they are, and then that connection
    /// closes, as any that nobody uses.
    pub fn leave_nearby(&self, destination: &PeerDestination) {
        if let Some(nearby) = &self.nearby {
            nearby
                .peers
                .send_if_modified(|peers| peers.remove(&peer(destination)).is_some());
        }
    }

    /// [`Self::connect_for_request`] for a call that ends by itself, which may
    /// go over a connection of [`Self::go_nearby`] if that is open.
    ///
    /// # Errors
    /// As [`Self::connect_for_request`].
    pub async fn connect_for_call(
        &self,
        destination: PeerDestination,
    ) -> Result<PeerConnectionHandle, PeerTransportError> {
        if let Some(connection) = self.selected_call_connection(&destination) {
            return Ok(connection);
        }
        self.connect_for_request(destination).await
    }

    /// Take an approved connection only while its lease, identity, pins and
    /// liveness remain current. Calls never initiate a reconnection. Only the
    /// chooser retries, after its cooldown and another successful check.
    #[must_use]
    pub fn selected_call_connection(
        &self,
        destination: &PeerDestination,
    ) -> Option<PeerConnectionHandle> {
        let handle = self.selected_probe_connection(destination)?;
        // Count the lease just taken and concurrent checkouts before they
        // become streams. A full secondary should not cost a call a wait or
        // crowd out its own readiness probe.
        let free = handle.inner.stream_permits.available_permits();
        let checked_out = handle.inner.handles.load(Ordering::Acquire);
        let reserve = self.limits.probe_reserve();
        (checked_out <= free.saturating_sub(reserve)).then_some(handle)
    }

    /// The same live selection, including when only probe capacity remains.
    #[must_use]
    pub fn selected_probe_connection(
        &self,
        destination: &PeerDestination,
    ) -> Option<PeerConnectionHandle> {
        let nearby = self.nearby.as_ref()?;
        let selected = nearby.peers.borrow();
        let inner = selected.get(&peer(destination))?.upgrade()?;
        if self.cancel.is_cancelled()
            || inner.cancel.is_cancelled()
            || inner.connection.is_closed()
            || inner.peer_closes_over_tcp()
            || inner.is_silent()
            || self
                .pin_provider
                .snapshot()
                .verify(&inner.identity)
                .is_err()
            || self
                .local_identity
                .as_ref()
                .is_some_and(|key| key.generation() > inner.local_generation)
        {
            return None;
        }
        let lease = ConnectionHandleLease::checkout(&inner.uses, &inner.handles)?;
        Some(PeerConnectionHandle {
            inner,
            _lease: lease,
        })
    }

    /// Stop using a failed connection without disturbing a newer choice.
    pub fn reject_selected_call(&self, destination: &PeerDestination, incarnation: u64) {
        if let Some(nearby) = &self.nearby {
            nearby.peers.send_if_modified(|peers| {
                let key = peer(destination);
                if let Some(selected) = peers.get(&key).and_then(Weak::upgrade)
                    && selected.incarnation == incarnation
                {
                    peers.remove(&key);
                    return true;
                }
                false
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PeerTransportLimits;

    async fn claim(
        owner: &mut Option<Inbound>,
        permits: &Semaphore,
        node: &str,
    ) -> Result<Option<Arc<()>>, PeerTransportError> {
        let admission = owner
            .as_ref()
            .unwrap()
            .admission(Instant::now() + Duration::from_secs(1));
        let (result, ()) =
            tokio::join!(admit(Some(admission), node), Inbound::next(owner, permits));
        result
    }

    #[tokio::test(start_paused = true)]
    async fn competing_handshake_cannot_consume_the_readiness_deadline() {
        let limits = PeerTransportLimits::default().spreading_over(16);
        let mut owner = Some(Inbound::new(&limits));
        let permits = Semaphore::new(16);
        let held = permits.try_acquire_many(16).unwrap();
        let start = Instant::now();
        let slow = Some(
            owner
                .as_ref()
                .unwrap()
                .admission(start + limits.handshake_timeout),
        );
        assert!(!owner.as_mut().unwrap().can_accept(&permits, 16));
        tokio::time::advance(Duration::from_millis(750)).await;
        assert!(!owner.as_mut().unwrap().can_accept(&permits, 16));
        tokio::time::timeout(Duration::from_secs(4), async {
            tokio::join!(
                Inbound::next(&mut owner, &permits),
                handshake_expired(&slow)
            );
        })
        .await
        .unwrap();
        assert!(start.elapsed() >= SATURATED_HANDSHAKE_GRACE);
        assert!(start.elapsed() < SATURATED_HANDSHAKE_GRACE + Duration::from_millis(10));
        drop(held);
        assert!(owner.as_mut().unwrap().can_accept(&permits, 16));
        assert!(!owner.as_ref().unwrap().unverified.is_cancelled());
    }

    #[tokio::test(start_paused = true)]
    async fn last_inbound_permit_waits_for_the_extra_handshake_to_finish() {
        let limits = PeerTransportLimits::default().spreading_over(16);
        let mut owner = Some(Inbound::new(&limits));
        let permits = Semaphore::new(16);
        let mut held = Vec::new();
        for index in 0..15 {
            let permit = permits.try_acquire().unwrap();
            let id = format!("relay-{}", index % 8);
            held.push((
                permit,
                claim(&mut owner, &permits, &id).await.unwrap().unwrap(),
            ));
        }
        let can_accept =
            |owner: &mut Option<Inbound>| owner.as_mut().unwrap().can_accept(&permits, 16);
        assert!(can_accept(&mut owner));
        let extra = permits.try_acquire().unwrap();
        // The ninth relay is already waiting on the other listener. Do
        // not take it while the extra is authenticating or being refused.
        assert!(!can_accept(&mut owner));
        assert!(matches!(
            claim(&mut owner, &permits, "relay-7").await,
            Err(PeerTransportError::Capacity)
        ));
        assert!(!can_accept(&mut owner));
        drop(extra);
        assert!(can_accept(&mut owner));
        let ninth = permits.try_acquire().unwrap();
        held.push((
            ninth,
            claim(&mut owner, &permits, "relay-8")
                .await
                .unwrap()
                .unwrap(),
        ));
        assert_eq!(held.len(), 16);
        assert!(permits.try_acquire().is_err());
        // With no decision outstanding, further overload fails promptly.
        assert!(can_accept(&mut owner));
    }
}
