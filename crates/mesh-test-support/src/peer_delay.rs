//! A test-only loopback path between two known UDP endpoints.
//! A dedicated worker keeps sub-ms delays independent of the application
//! runtime. Only datagrams from the two endpoints count toward a profile.
#![forbid(unsafe_code)]

use std::{
    collections::VecDeque,
    io::ErrorKind,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// What the system may hold of the packets that come together.
const BUFFER: usize = 2 * 1024 * 1024;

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

#[derive(Default)]
struct Stats {
    sent: u64,
    dropped: u64,
    reordered_pairs: u64,
    wait: Duration,
}

struct Packet {
    arrival: Instant,
    target: SocketAddr,
    data: Vec<u8>,
    completes_swap: bool,
}

pub struct PeerDelay {
    pub address: SocketAddr,
    profile: Profile,
    stopped: Arc<AtomicBool>,
    worker: Option<JoinHandle<Stats>>,
}

impl PeerDelay {
    fn join(&mut self) -> thread::Result<Stats> {
        self.stopped.store(true, Ordering::Release);
        self.worker.take().unwrap().join()
    }

    /// Join the worker and verify the chosen impairment affected real traffic.
    pub fn stop(mut self) {
        let Stats {
            sent,
            dropped,
            reordered_pairs,
            wait,
        } = self.join().expect("peer delay worker failed");
        assert!(sent > 0, "no datagrams crossed the delay fixture");
        println!(
            "MESH_DELAY target_rtt_ms={} packets={sent} mean_queue_us={:.1} profile={:?} dropped={dropped} reordered_pairs={reordered_pairs}",
            self.profile.rtt_ms(),
            wait.as_secs_f64() * 1e6 / sent as f64,
            self.profile
        );
        match self.profile {
            Profile::PeriodicLoss | Profile::SizeLimit => {
                assert!(dropped > 0, "loss profile dropped no packets")
            }
            Profile::BurstLoss => assert_eq!(dropped, 3),
            Profile::Reorder => assert!(reordered_pairs > 0, "no reordered pair was sent"),
            Profile::Delay(_) => assert_eq!(dropped, 0),
        }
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
    // A burst that finds no room here is lost, and no profile asked for that.
    // Windows gives a socket 64 KiB.
    let options = socket2::SockRef::from(&socket);
    options.set_recv_buffer_size(BUFFER).unwrap();
    options.set_send_buffer_size(BUFFER).unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    let stopped = Arc::new(AtomicBool::new(false));
    let stop = stopped.clone();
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
        let mut stats = Stats::default();
        let mut total = 0u64;
        let mut from_owner = 0u64;
        while !stop.load(Ordering::Acquire) {
            if let Some(packet) = queued.pop_front_if(|p| p.arrival.elapsed() >= one_way) {
                stats.wait += packet.arrival.elapsed();
                socket.send_to(&packet.data, packet.target).unwrap();
                queued_bytes -= packet.data.len();
                if packet.data.capacity() <= 2048 {
                    recycled.push(packet.data);
                }
                stats.sent += 1;
                stats.reordered_pairs += u64::from(packet.completes_swap);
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
            let target = if from == ingress {
                owner
            } else if from == owner {
                from_owner += 1;
                ingress
            } else {
                continue;
            };
            total += 1;
            let drop_packet = match profile {
                Profile::PeriodicLoss => total.is_multiple_of(200),
                Profile::BurstLoss => from == owner && (512..=514).contains(&from_owner),
                Profile::SizeLimit => len > 1200,
                _ => false,
            };
            if drop_packet {
                stats.dropped += 1;
            } else if one_way.is_zero() {
                socket.send_to(&buffer[..len], target).unwrap();
                stats.sent += 1;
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
        stats
    });
    PeerDelay {
        address,
        profile,
        stopped,
        worker: Some(worker),
    }
}
