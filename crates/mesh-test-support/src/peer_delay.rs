//! A test-only loopback path between one client endpoint and one owner.
//! A dedicated worker keeps sub-ms delays independent of the application
//! runtime. Only datagrams from the owner and current ingress count toward a
//! profile.
#![forbid(unsafe_code)]

use std::{
    collections::VecDeque,
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// What the system may hold of the packets that come together.
const BUFFER: usize = 2 * 1024 * 1024;

/// The direction in which a datagram travels through the fixture.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Direction {
    /// From the client-side ingress socket to the owner.
    IngressToOwner,
    /// From the owner back to the client-side ingress socket.
    OwnerToIngress,
}

impl Direction {
    const fn bit(self) -> u8 {
        match self {
            Self::IngressToOwner => 1,
            Self::OwnerToIngress => 2,
        }
    }
}

/// Traffic observed in one direction while the fixture was running.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct DirectionStats {
    /// Datagrams sent to the destination socket.
    pub forwarded_packets: u64,
    /// Datagrams intentionally discarded by a profile, a directional block,
    /// or fixture shutdown.
    pub dropped_packets: u64,
    /// Bytes sent to the destination socket.
    pub forwarded_bytes: u64,
    /// Bytes intentionally discarded.
    pub dropped_bytes: u64,
    /// Subset of the drops caused by a dynamic directional block.
    pub blocked_packets: u64,
    /// Subset selected by the configured profile, excluding dynamic blocks.
    pub profile_drops: u64,
}

/// Final counters and cleanup evidence from a stopped fixture.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct RunStats {
    /// Client-to-owner traffic.
    pub ingress_to_owner: DirectionStats,
    /// Owner-to-client traffic.
    pub owner_to_ingress: DirectionStats,
    /// Adjacent packet pairs transmitted in reverse order.
    pub reordered_pairs: u64,
    /// Total time spent waiting in the fixture's delay queue.
    pub queued_for: Duration,
    /// Work still buffered when stop was requested.
    pub buffered_packets_at_stop: usize,
    /// Bytes still buffered when stop was requested.
    pub buffered_bytes_at_stop: usize,
    /// Buffered packets after the worker joined and cleared its queue.
    pub buffered_packets_after_cleanup: usize,
    /// Buffered bytes after the worker joined and cleared its queue.
    pub buffered_bytes_after_cleanup: usize,
    /// Fixture workers still running after `stop` joined them.
    pub active_workers_after_cleanup: usize,
}

impl RunStats {
    fn direction_mut(&mut self, direction: Direction) -> &mut DirectionStats {
        match direction {
            Direction::IngressToOwner => &mut self.ingress_to_owner,
            Direction::OwnerToIngress => &mut self.owner_to_ingress,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Delay(u64),
    /// Drop every 200th datagram across both directions.
    PeriodicLoss,
    /// Drop three consecutive datagrams sent by the owner.
    BurstLoss,
    /// Discard UDP payloads above 1,200 bytes, including QUIC MTU probes.
    SizeLimit,
    /// Reverse adjacent queued packets travelling in the same direction.
    Reorder,
}

impl Profile {
    pub const IMPAIRED: [Self; 4] = [
        Self::PeriodicLoss,
        Self::BurstLoss,
        Self::SizeLimit,
        Self::Reorder,
    ];

    pub fn rtt_ms(self) -> u64 {
        match self {
            Self::Delay(ms) => ms,
            _ => 3,
        }
    }
}

struct Packet {
    arrival: Instant,
    target: SocketAddr,
    direction: Direction,
    data: Vec<u8>,
    completes_swap: bool,
}

pub struct PeerDelay {
    pub address: SocketAddr,
    profile: Profile,
    stopped: Arc<AtomicBool>,
    blocked: Arc<AtomicU8>,
    observed: Arc<[AtomicU64; 2]>,
    worker: Option<JoinHandle<RunStats>>,
}

impl PeerDelay {
    fn join(&mut self) -> thread::Result<RunStats> {
        self.stopped.store(true, Ordering::Release);
        self.worker.take().unwrap().join().map(|mut stats| {
            stats.active_workers_after_cleanup = 0;
            stats
        })
    }

    /// Cumulative packets dropped by the selected partition so far. A
    /// controller can observe a new drop before it heals a direction.
    /// Profile loss and teardown disposal never advance this counter.
    pub fn blocked_packets(&self, direction: Direction) -> u64 {
        self.observed[direction as usize].load(Ordering::Acquire)
    }

    /// Start or clear a one-way blackhole without changing the reverse path.
    pub fn set_blocked(&self, direction: Direction, blocked: bool) {
        let bit = direction.bit();
        if blocked {
            self.blocked.fetch_or(bit, Ordering::AcqRel);
        } else {
            self.blocked.fetch_and(!bit, Ordering::AcqRel);
        }
    }

    /// Join the worker and return per-direction traffic and cleanup evidence.
    pub fn stop(mut self) -> RunStats {
        let stats = self.join().expect("peer delay worker failed");
        let forwarded =
            stats.ingress_to_owner.forwarded_packets + stats.owner_to_ingress.forwarded_packets;
        assert!(forwarded > 0, "no datagrams crossed the delay fixture");
        println!(
            "MESH_DELAY target_rtt_ms={} ingress_to_owner_forwarded={} ingress_to_owner_dropped={} owner_to_ingress_forwarded={} owner_to_ingress_dropped={} ingress_to_owner_blocked={} owner_to_ingress_blocked={} mean_queue_us={:.1} profile={:?} reordered_pairs={} buffered_at_stop={} buffered_bytes_at_stop={} buffered_after_cleanup={} buffered_bytes_after_cleanup={} active_workers_after_cleanup={}",
            self.profile.rtt_ms(),
            stats.ingress_to_owner.forwarded_packets,
            stats.ingress_to_owner.dropped_packets,
            stats.owner_to_ingress.forwarded_packets,
            stats.owner_to_ingress.dropped_packets,
            stats.ingress_to_owner.blocked_packets,
            stats.owner_to_ingress.blocked_packets,
            stats.queued_for.as_secs_f64() * 1e6 / forwarded.max(1) as f64,
            self.profile,
            stats.reordered_pairs,
            stats.buffered_packets_at_stop,
            stats.buffered_bytes_at_stop,
            stats.buffered_packets_after_cleanup,
            stats.buffered_bytes_after_cleanup,
            stats.active_workers_after_cleanup,
        );
        match self.profile {
            Profile::PeriodicLoss | Profile::SizeLimit => {
                assert!(
                    stats.ingress_to_owner.profile_drops + stats.owner_to_ingress.profile_drops > 0,
                    "loss profile dropped no packets"
                )
            }
            Profile::BurstLoss => {
                assert_eq!(stats.owner_to_ingress.profile_drops, 3)
            }
            Profile::Reorder => assert!(stats.reordered_pairs > 0, "no reordered pair was sent"),
            Profile::Delay(_) => {}
        }
        assert_eq!(stats.buffered_packets_after_cleanup, 0);
        assert_eq!(stats.buffered_bytes_after_cleanup, 0);
        assert_eq!(stats.active_workers_after_cleanup, 0);
        stats
    }
}

impl Drop for PeerDelay {
    fn drop(&mut self) {
        // A timeout or assertion can end the test before explicit shutdown.
        if self.worker.is_some() {
            let _ = self.join();
        }
    }
}

/// A zero target uses the same socket with immediate forwarding.
pub fn start(ingress: SocketAddr, owner: SocketAddr, rtt_ms: u64) -> PeerDelay {
    start_profile(ingress, owner, Profile::Delay(rtt_ms))
}

/// Route through the returned address. The logged delay is time in the queue only.
pub fn start_profile(ingress: SocketAddr, owner: SocketAddr, profile: Profile) -> PeerDelay {
    assert!(ingress.ip().is_loopback() && ingress.ip() == owner.ip() && ingress != owner);
    let socket = UdpSocket::bind(SocketAddr::new(owner.ip(), 0)).unwrap();
    start_on(ingress, owner, socket, profile)
}

/// Use a caller-bound loopback UDP socket as the fixture's address.
///
/// This lets a test pair the UDP forwarder with a TCP listener on the same
/// local port, as a real relay commonly does. A zero ingress port accepts
/// loopback source ports and routes owner replies to the last ingress seen;
/// this mode is for one-client fixtures. Otherwise only the named ingress
/// endpoint is routed.
pub fn start_on(
    ingress: SocketAddr,
    owner: SocketAddr,
    socket: UdpSocket,
    profile: Profile,
) -> PeerDelay {
    assert!(ingress.ip().is_loopback() && ingress.ip() == owner.ip());
    let address = socket.local_addr().expect("bound peer delay socket");
    assert_eq!(
        address.ip(),
        owner.ip(),
        "fixture socket must share loopback IP"
    );
    assert_ne!(address, owner, "fixture and owner sockets must differ");
    // A burst that finds no room here is lost, and no profile asked for that.
    // Windows gives a socket 64 KiB.
    let options = socket2::SockRef::from(&socket);
    options.set_recv_buffer_size(BUFFER).unwrap();
    options.set_send_buffer_size(BUFFER).unwrap();
    socket.set_nonblocking(true).unwrap();
    let stopped = Arc::new(AtomicBool::new(false));
    let stop = stopped.clone();
    let blocked = Arc::new(AtomicU8::new(0));
    let worker_blocked = blocked.clone();
    let observed = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
    let worker_observed = observed.clone();
    let worker = thread::spawn(move || {
        let one_way = Duration::from_millis(profile.rtt_ms()) / 2;
        let mut buffer = vec![0; 65536];
        // A single delayed bulk stream can fill more than 2,048 packets.
        // Grow only with traffic and also cap payload bytes for large datagrams.
        const MAX_PACKETS: usize = 8192;
        const MAX_BYTES: usize = 16 * 1024 * 1024;
        let mut queued = VecDeque::<Packet>::new();
        let mut queued_bytes = 0usize;
        let mut recycled = Vec::<Vec<u8>>::new();
        let mut stats = RunStats::default();
        let mut total = 0u64;
        let mut from_owner = 0u64;
        let mut last_ingress = (ingress.port() != 0).then_some(ingress);
        while !stop.load(Ordering::Acquire) {
            if let Some(packet) = queued.pop_front_if(|p| p.arrival.elapsed() >= one_way) {
                stats.queued_for += packet.arrival.elapsed();
                queued_bytes -= packet.data.len();
                let forwarded =
                    worker_blocked.load(Ordering::Acquire) & packet.direction.bit() == 0;
                if !forwarded {
                    let direction_stats = stats.direction_mut(packet.direction);
                    direction_stats.dropped_packets += 1;
                    direction_stats.dropped_bytes += packet.data.len() as u64;
                    direction_stats.blocked_packets += 1;
                    worker_observed[packet.direction as usize]
                        .store(direction_stats.blocked_packets, Ordering::Release);
                } else {
                    socket.send_to(&packet.data, packet.target).unwrap();
                    let direction_stats = stats.direction_mut(packet.direction);
                    direction_stats.forwarded_packets += 1;
                    direction_stats.forwarded_bytes += packet.data.len() as u64;
                }
                if packet.data.capacity() <= 2048 {
                    recycled.push(packet.data);
                }
                if forwarded {
                    stats.reordered_pairs += u64::from(packet.completes_swap);
                }
                continue;
            }
            let (len, from) = match socket.recv_from(&mut buffer) {
                Ok(packet) => packet,
                Err(error) if error.kind() == ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_micros(50));
                    continue;
                }
                Err(error) => panic!("loopback receive failed: {error}"),
            };
            let (direction, target) = if from == owner {
                from_owner += 1;
                (Direction::OwnerToIngress, last_ingress.unwrap_or(ingress))
            } else if from.ip() == ingress.ip() && (ingress.port() == 0 || from == ingress) {
                last_ingress = Some(from);
                (Direction::IngressToOwner, owner)
            } else {
                continue;
            };
            total += 1;
            let blocked_now = worker_blocked.load(Ordering::Acquire) & direction.bit() != 0;
            let profile_drop = match profile {
                Profile::PeriodicLoss => total.is_multiple_of(200),
                Profile::BurstLoss => {
                    direction == Direction::OwnerToIngress && (512..=514).contains(&from_owner)
                }
                Profile::SizeLimit => len > 1200,
                _ => false,
            };
            if blocked_now || profile_drop {
                let direction_stats = stats.direction_mut(direction);
                direction_stats.dropped_packets += 1;
                direction_stats.dropped_bytes += len as u64;
                if blocked_now {
                    direction_stats.blocked_packets += 1;
                    worker_observed[direction as usize]
                        .store(direction_stats.blocked_packets, Ordering::Release);
                } else {
                    direction_stats.profile_drops += 1;
                }
            } else if one_way.is_zero() {
                socket.send_to(&buffer[..len], target).unwrap();
                let direction_stats = stats.direction_mut(direction);
                direction_stats.forwarded_packets += 1;
                direction_stats.forwarded_bytes += len as u64;
            } else {
                let n = queued.len();
                assert!(
                    n < MAX_PACKETS && queued_bytes + len <= MAX_BYTES,
                    "delay fixture queue overflow"
                );
                let mut data = recycled.pop().unwrap_or_else(|| Vec::with_capacity(1500));
                data.clear();
                data.extend_from_slice(&buffer[..len]);
                queued_bytes += len;
                queued.push_back(Packet {
                    arrival: Instant::now(),
                    target,
                    direction,
                    data,
                    completes_swap: false,
                });
                if profile == Profile::Reorder
                    && total.is_multiple_of(64)
                    && n > 0
                    && queued[n - 1].target == target
                {
                    queued.swap(n - 1, n);
                    // Count only after both packets have been transmitted.
                    queued[n].completes_swap = true;
                }
            }
        }
        stats.buffered_packets_at_stop = queued.len();
        stats.buffered_bytes_at_stop = queued_bytes;
        for packet in queued.drain(..) {
            queued_bytes -= packet.data.len();
            let direction_stats = stats.direction_mut(packet.direction);
            direction_stats.dropped_packets += 1;
            direction_stats.dropped_bytes += packet.data.len() as u64;
        }
        stats.buffered_packets_after_cleanup = queued.len();
        stats.buffered_bytes_after_cleanup = queued_bytes;
        stats
    });
    PeerDelay {
        address,
        profile,
        stopped,
        blocked,
        observed,
        worker: Some(worker),
    }
}
