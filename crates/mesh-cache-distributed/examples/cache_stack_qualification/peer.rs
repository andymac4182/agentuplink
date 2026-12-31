//! Bounded loopback peer adapter and listener used only by this scenario.

use super::{NodeStores, REPLICA_NAMESPACE};
use bytes::Bytes;
use mesh_cache::disk::DiskError;
use mesh_coordination::{LeaseToken, redis::RedisBackend};
use meshmallow_cache_distributed::{
    Hit, Store,
    coordination::ReplicaAdvertisementCoordinator,
    engine::{AdvertisementRegistration, HolderDiscoveryRequest, PeerBackend},
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{oneshot, watch},
    task::JoinHandle,
    time::{self, Instant},
};

const AUTH_PROTOCOL: &[u8; 4] = b"MC01";
const MAX_PEER_KEY_BYTES: usize = 4096;
const MAX_PEER_VALUE_BYTES: usize = 1 << 20;
const MAX_PEER_CONNECTIONS: usize = 32;
const PEER_OPERATION_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) fn make_peer_backend(
    local: Bytes,
    targets: Vec<PeerTarget>,
    redis: Arc<RedisBackend>,
    holder_tokens: BTreeMap<Bytes, LeaseToken>,
    replication_release: watch::Receiver<bool>,
) -> Result<LoopbackPeers, String> {
    let advertisements = ReplicaAdvertisementCoordinator::new(redis, REPLICA_NAMESPACE)
        .map_err(|error| error.to_string())?;
    Ok(LoopbackPeers {
        local,
        targets,
        advertisements,
        holder_tokens,
        replication_release,
        counters: Arc::new(PeerCounters::default()),
    })
}

#[derive(Clone)]
pub(super) struct PeerTarget {
    id: Bytes,
    address: SocketAddr,
    secret: [u8; 32],
}

pub(super) fn target(id: &[u8], address: SocketAddr, secret: [u8; 32]) -> PeerTarget {
    PeerTarget {
        id: Bytes::copy_from_slice(id),
        address,
        secret,
    }
}

#[derive(Default)]
pub(super) struct PeerCounters {
    pub(super) reads: AtomicUsize,
    pub(super) hits: AtomicUsize,
    pub(super) advertisements: AtomicUsize,
    pub(super) holder_lookups: AtomicUsize,
    pub(super) holder_matches: AtomicUsize,
    pub(super) authenticated_requests: AtomicUsize,
    pub(super) memory_hits: AtomicUsize,
    pub(super) disk_hits: AtomicUsize,
}

#[derive(Clone)]
pub(super) struct LoopbackPeers {
    local: Bytes,
    targets: Vec<PeerTarget>,
    pub(super) advertisements: ReplicaAdvertisementCoordinator<RedisBackend>,
    holder_tokens: BTreeMap<Bytes, LeaseToken>,
    replication_release: watch::Receiver<bool>,
    pub(super) counters: Arc<PeerCounters>,
}

impl LoopbackPeers {
    fn find(&self, peer: &Bytes) -> io::Result<&PeerTarget> {
        self.targets
            .iter()
            .find(|target| target.id == peer)
            .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, "peer is not approved"))
    }

    async fn connect(&self, target: &PeerTarget) -> io::Result<TcpStream> {
        let mut stream = time::timeout(PEER_OPERATION_TIMEOUT, TcpStream::connect(target.address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer dial timed out"))??;
        stream.write_all(AUTH_PROTOCOL).await?;
        let mut nonce = [0u8; 16];
        stream.read_exact(&mut nonce).await?;
        stream.write_all(&proof(&target.secret, &nonce)).await?;
        if stream.read_u8().await? != 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "peer rejected the loopback key proof",
            ));
        }
        self.counters
            .authenticated_requests
            .fetch_add(1, Ordering::Relaxed);
        Ok(stream)
    }

    pub(super) async fn rejects_bad_proof(&self, target: &PeerTarget) -> io::Result<bool> {
        let bad = [0u8; 32];
        let mut stream = time::timeout(PEER_OPERATION_TIMEOUT, TcpStream::connect(target.address))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "peer auth probe timed out"))??;
        stream.write_all(AUTH_PROTOCOL).await?;
        let mut nonce = [0u8; 16];
        stream.read_exact(&mut nonce).await?;
        stream.write_all(&proof(&bad, &nonce)).await?;
        Ok(stream.read_u8().await? == 0)
    }
}

impl PeerBackend for LoopbackPeers {
    type Peer = Bytes;
    type Error = io::Error;

    async fn candidates(&self, _key: &[u8]) -> Result<Vec<Self::Peer>, Self::Error> {
        Ok(self
            .targets
            .iter()
            .filter(|target| target.id != self.local)
            .map(|target| target.id.clone())
            .collect())
    }

    async fn discover_holders(
        &self,
        request: HolderDiscoveryRequest<'_, Self::Peer>,
    ) -> Result<Vec<Self::Peer>, Self::Error> {
        self.counters.holder_lookups.fetch_add(1, Ordering::Relaxed);
        let mut holders = Vec::new();
        let mut reply_bytes = 0usize;
        for peer in request.approved_peers.iter().take(request.max_lookups) {
            let Some(token) = self.holder_tokens.get(peer).copied() else {
                continue;
            };
            let found = time::timeout_at(
                request.deadline,
                self.advertisements
                    .read_metadata(request.key, request.metadata, token),
            )
            .await;
            if Instant::now() >= request.deadline || !matches!(found, Ok(Ok(Some(_)))) {
                continue;
            }
            let next = reply_bytes.saturating_add(peer.len());
            if next > request.max_reply_bytes || holders.len() >= request.max_candidates {
                break;
            }
            reply_bytes = next;
            holders.push(peer.clone());
            self.counters.holder_matches.fetch_add(1, Ordering::Relaxed);
        }
        Ok(holders)
    }

    async fn get(&self, peer: Self::Peer, key: Bytes) -> Result<Option<Hit>, Self::Error> {
        let target = self.find(&peer)?;
        self.counters.reads.fetch_add(1, Ordering::Relaxed);
        let mut stream = self.connect(target).await?;
        stream.write_u8(1).await?;
        write_bytes(&mut stream, &key).await?;
        let status = stream.read_u8().await?;
        if status == 0 {
            return Ok(None);
        }
        if status == 2 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "peer read admission is exhausted",
            ));
        }
        if status != 1 {
            return Err(io::Error::other("peer rejected a bounded read request"));
        }
        let tier = stream.read_u8().await?;
        let ttl_ms = stream.read_u64().await?;
        let value_len = read_len(&mut stream, MAX_PEER_VALUE_BYTES).await?;
        let mut value = vec![0; value_len];
        stream.read_exact(&mut value).await?;
        let expires_at = Instant::now()
            .checked_add(Duration::from_millis(ttl_ms))
            .ok_or_else(|| io::Error::other("peer expiry exceeded monotonic clock range"))?;
        self.counters.hits.fetch_add(1, Ordering::Relaxed);
        match tier {
            1 => {
                self.counters.memory_hits.fetch_add(1, Ordering::Relaxed);
            }
            2 => {
                self.counters.disk_hits.fetch_add(1, Ordering::Relaxed);
            }
            _ => return Err(io::Error::other("peer returned an unknown serving tier")),
        }
        Ok(Some(Hit {
            value: Bytes::from(value),
            expires_at,
        }))
    }

    async fn put(&self, peer: &Self::Peer, key: &[u8], hit: Hit) -> Result<(), Self::Error> {
        let target = self.find(peer)?;
        let mut release = self.replication_release.clone();
        while !*release.borrow() {
            release
                .changed()
                .await
                .map_err(|_| io::Error::other("replication release channel closed"))?;
        }
        let mut stream = self.connect(target).await?;
        stream.write_u8(2).await?;
        write_bytes(&mut stream, key).await?;
        let ttl = hit.expires_at.saturating_duration_since(Instant::now());
        stream
            .write_u64(ttl.as_millis().min(u64::MAX as u128) as u64)
            .await?;
        write_bytes(&mut stream, &hit.value).await?;
        if stream.read_u8().await? != 1 {
            return Err(io::Error::other("peer did not commit the complete replica"));
        }
        Ok(())
    }

    async fn advertise(
        &self,
        _peer: &Self::Peer,
        _key: &[u8],
        _expires_at: Instant,
    ) -> Result<(), Self::Error> {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "exact committed bytes are required for a holder advertisement",
        ))
    }

    async fn advertise_committed(
        &self,
        peer: &Self::Peer,
        key: &[u8],
        hit: &Hit,
    ) -> Result<AdvertisementRegistration, Self::Error> {
        let token = self
            .holder_tokens
            .get(peer)
            .copied()
            .ok_or_else(|| io::Error::other("peer holder token is missing"))?;
        let registration = self
            .advertisements
            .advertise(key, hit, token)
            .await
            .map_err(io::Error::other)?;
        self.counters.advertisements.fetch_add(1, Ordering::Relaxed);
        Ok(registration)
    }
}

#[derive(Default)]
pub(super) struct PeerServerCounters {
    pub(super) read_refusals: AtomicUsize,
    pub(super) authenticated: AtomicUsize,
    pub(super) rejected: AtomicUsize,
    pub(super) reads: AtomicUsize,
    pub(super) writes: AtomicUsize,
}

pub(super) struct PeerListener {
    pub(super) peer: Bytes,
    pub(super) address: SocketAddr,
    pub(super) counters: Arc<PeerServerCounters>,
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<Result<(), String>>>,
}

impl PeerListener {
    pub(super) async fn stop(mut self) -> Result<SocketAddr, String> {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let Some(mut task) = self.task.take() else {
            return Ok(self.address);
        };
        match time::timeout(Duration::from_secs(5), &mut task).await {
            Ok(Ok(Ok(()))) => Ok(self.address),
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(error)) => Err(format!("peer listener task failed: {error}")),
            Err(_) => {
                task.abort();
                let _ = task.await;
                Err("peer listener did not stop before its deadline".to_owned())
            }
        }
    }
}

pub(super) async fn start_peer_listener(
    peer: Bytes,
    secret: [u8; 32],
    stores: NodeStores,
) -> Result<PeerListener, String> {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .map_err(|error| error.to_string())?;
    let address = listener.local_addr().map_err(|error| error.to_string())?;
    let counters = Arc::new(PeerServerCounters::default());
    let server_counters = Arc::clone(&counters);
    let (stop_sender, stop_receiver) = oneshot::channel();
    let task = tokio::spawn(async move {
        run_peer_listener(listener, secret, stores, server_counters, stop_receiver).await
    });
    Ok(PeerListener {
        peer,
        address,
        counters,
        stop: Some(stop_sender),
        task: Some(task),
    })
}

static NEXT_NONCE: AtomicU64 = AtomicU64::new(1);

async fn run_peer_listener(
    listener: TcpListener,
    secret: [u8; 32],
    stores: NodeStores,
    counters: Arc<PeerServerCounters>,
    mut stop: oneshot::Receiver<()>,
) -> Result<(), String> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        if connections.len() >= MAX_PEER_CONNECTIONS {
            let _ = connections.join_next().await;
        }
        tokio::select! {
            biased;
            _ = &mut stop => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted.map_err(|error| error.to_string())?;
                let stores = NodeStores {
                    memory: Arc::clone(&stores.memory),
                    disk: Arc::clone(&stores.disk),
                };
                let counters = Arc::clone(&counters);
                connections.spawn(async move {
                    time::timeout(
                        PEER_OPERATION_TIMEOUT,
                        serve_peer_connection(stream, secret, stores, counters),
                    )
                    .await
                    .map_err(|_| "peer connection exceeded its operation bound".to_owned())?
                    .map_err(|error| error.to_string())
                });
            }
        }
    }
    let mut failure = None;
    while let Some(result) = connections.join_next().await {
        match result {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                failure.get_or_insert(error);
            }
            Err(error) => {
                failure.get_or_insert_with(|| error.to_string());
            }
        }
    }
    failure.map_or(Ok(()), Err)
}

async fn serve_peer_connection(
    mut stream: TcpStream,
    secret: [u8; 32],
    stores: NodeStores,
    counters: Arc<PeerServerCounters>,
) -> io::Result<()> {
    let mut magic = [0u8; 4];
    stream.read_exact(&mut magic).await?;
    if &magic != AUTH_PROTOCOL {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unknown peer protocol",
        ));
    }
    let serial = NEXT_NONCE.fetch_add(1, Ordering::Relaxed);
    let mut nonce = [0u8; 16];
    nonce[..8].copy_from_slice(&serial.to_be_bytes());
    nonce[8..].copy_from_slice(&(std::process::id() as u64).to_be_bytes());
    stream.write_all(&nonce).await?;
    let mut received = [0u8; 32];
    stream.read_exact(&mut received).await?;
    if !constant_time_eq(&proof(&secret, &nonce), &received) {
        counters.rejected.fetch_add(1, Ordering::Relaxed);
        stream.write_u8(0).await?;
        return Ok(());
    }
    counters.authenticated.fetch_add(1, Ordering::Relaxed);
    stream.write_u8(1).await?;
    match stream.read_u8().await? {
        1 => {
            counters.reads.fetch_add(1, Ordering::Relaxed);
            let key = read_bytes(&mut stream, MAX_PEER_KEY_BYTES).await?;
            match peer_get(&stores, &key).await {
                Ok(None) => {
                    stream.write_u8(0).await?;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    counters.read_refusals.fetch_add(1, Ordering::Relaxed);
                    stream.write_u8(2).await?;
                }
                Err(error) => return Err(error),
                Ok(Some((tier, hit))) => {
                    stream.write_u8(1).await?;
                    stream.write_u8(tier).await?;
                    let ttl_ms = hit
                        .expires_at
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .min(u64::MAX as u128) as u64;
                    stream.write_u64(ttl_ms).await?;
                    write_bytes(&mut stream, &hit.value).await?;
                }
            }
        }
        2 => {
            let key = read_bytes(&mut stream, MAX_PEER_KEY_BYTES).await?;
            let ttl = Duration::from_millis(stream.read_u64().await?);
            let value = read_bytes(&mut stream, MAX_PEER_VALUE_BYTES).await?;
            if ttl.is_zero() {
                stream.write_u8(0).await?;
                return Ok(());
            }
            match stores.disk.put(&key, &value, ttl).await {
                Ok(()) => {}
                Err(DiskError::Capacity) => {
                    stream.write_u8(0).await?;
                    return Ok(());
                }
                Err(error) => return Err(io::Error::other(error)),
            }
            stores
                .memory
                .put(&key, &value, ttl)
                .await
                .map_err(io::Error::other)?;
            counters.writes.fetch_add(1, Ordering::Relaxed);
            stream.write_u8(1).await?;
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unknown peer operation",
            ));
        }
    }
    Ok(())
}

async fn peer_get(stores: &NodeStores, key: &[u8]) -> io::Result<Option<(u8, Hit)>> {
    if let Some(hit) = stores
        .memory
        .observe(key)
        .await
        .map_err(|error| io::Error::other(error.to_string()))?
    {
        return Ok(Some((1, hit.into_hit())));
    }
    match stores.disk.observe(key).await {
        Ok(hit) => Ok(hit.map(|hit| (2, hit.into_hit()))),
        Err(DiskError::Capacity) => Err(io::Error::from(io::ErrorKind::WouldBlock)),
        Err(error) => Err(io::Error::other(error)),
    }
}

async fn write_bytes<W: AsyncWriteExt + Unpin>(stream: &mut W, bytes: &[u8]) -> io::Result<()> {
    let len = u32::try_from(bytes.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "peer value is too large"))?;
    stream.write_u32(len).await?;
    stream.write_all(bytes).await
}

async fn read_bytes<R: AsyncReadExt + Unpin>(stream: &mut R, limit: usize) -> io::Result<Vec<u8>> {
    let len = read_len(stream, limit).await?;
    let mut value = vec![0; len];
    stream.read_exact(&mut value).await?;
    Ok(value)
}

async fn read_len<R: AsyncReadExt + Unpin>(stream: &mut R, limit: usize) -> io::Result<usize> {
    let len = usize::try_from(stream.read_u32().await?)
        .map_err(|_| io::Error::other("peer length conversion failed"))?;
    if len > limit {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "peer frame exceeds its limit",
        ));
    }
    Ok(len)
}

fn proof(secret: &[u8; 32], nonce: &[u8; 16]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(secret);
    digest.update(nonce);
    digest.finalize().into()
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}
