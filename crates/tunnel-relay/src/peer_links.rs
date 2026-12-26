//! How many connections relays keep between them.
//!
//! Every device whose data socket arrived at another relay than its session,
//! and every call that is forwarded, holds a place on a connection between two
//! relays as long as it is open. A connection has 128 places. A relay opens
//! more connections as places run out and closes those it no longer needs. How
//! many there can be is a matter of memory, so each relay works that out for
//! itself and tells the others how many it takes from each of them, with the
//! answer to every health probe. So the shares change when relays join and
//! leave, and a relay that says nothing, an older one, gets one connection.

use tunnel_transport::MAX_PEER_LANES;

/// What a connection with 128 open requests that move nothing needs at one of
/// its ends, rounded up: 8 to 11 KiB a request were measured in the transport,
/// and each has a task and queues in the relay too.
const CONNECTION_BYTES: u64 = 3 * 1024 * 1024;

/// The connections to other relays may take up one part in this many of the
/// memory, and those from them as much again.
const PART_OF_MEMORY: u64 = 8;

/// Where the system does not say how much memory there is.
const UNKNOWN_MEMORY: u64 = 4 * 1024 * 1024 * 1024;

/// So many are kept for the first connection of each relay, and for new ones
/// while keys change.
const FIRST: usize = tunnel_transport::DEFAULT_PEER_DESTINATIONS;

const FEWEST: usize = FIRST + 16;
const MOST: usize = 2048;

/// The most connections between this relay and the others.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerLinks {
    /// To all of them together, and as many from them.
    pub all: usize,
    /// To each.
    pub to_each: usize,
}

impl PeerLinks {
    /// The number for so many bytes of memory, and no more than `most` with
    /// each relay.
    #[must_use]
    pub fn for_memory(memory: Option<u64>, most: Option<usize>) -> Self {
        let bytes = memory.unwrap_or(UNKNOWN_MEMORY) / PART_OF_MEMORY;
        let all = usize::try_from(bytes / CONNECTION_BYTES).unwrap_or(MOST);
        let all = all.clamp(FEWEST, MOST);
        let to_each = most.unwrap_or(MAX_PEER_LANES).clamp(1, all - FIRST);
        Self { all, to_each }
    }

    /// How many this relay takes from each of so many others.
    #[must_use]
    pub fn from_each(self, relays: usize) -> usize {
        ((self.all - FIRST) / relays.max(1)).clamp(1, self.to_each)
    }
}

/// The memory this process may use, where the system says so: that of the
/// machine, or less in a container or a service with a limit.
#[must_use]
pub fn memory() -> Option<u64> {
    let read = |path: &str| std::fs::read_to_string(path).ok();
    let machine = read("/proc/meminfo").and_then(|text| total_of(&text));
    let own = read("/proc/self/cgroup")
        .and_then(|text| {
            Some(
                text.lines()
                    .find_map(|line| line.strip_prefix("0::"))?
                    .to_owned(),
            )
        })
        .map(|group| format!("/sys/fs/cgroup{}/memory.max", group.trim_end_matches('/')));
    let limits = own.into_iter().chain([
        "/sys/fs/cgroup/memory.max".to_owned(),
        "/sys/fs/cgroup/memory/memory.limit_in_bytes".to_owned(),
    ]);
    limits
        .filter_map(|path| read(&path)?.trim().parse().ok())
        .chain(machine)
        .min()
}

/// The `MemTotal` of `/proc/meminfo`, in bytes.
fn total_of(meminfo: &str) -> Option<u64> {
    let line = meminfo
        .lines()
        .find_map(|line| line.strip_prefix("MemTotal:"))?;
    let kib: u64 = line.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kib.checked_mul(1024)
}

#[cfg(test)]
mod tests {
    use super::{FIRST, PeerLinks, memory, total_of};

    const GIB: u64 = 1024 * 1024 * 1024;

    #[test]
    fn the_number_of_connections_follows_the_memory() {
        let of = |gib| PeerLinks::for_memory(Some(gib * GIB), None);
        assert_eq!(of(2).all, 85);
        assert_eq!(of(4).all, 170);
        assert_eq!(of(32).all, 1365);
        // A small machine still has more than one for each of a few relays,
        // and a large one does not open connections without end.
        assert_eq!(PeerLinks::for_memory(Some(GIB / 4), None).all, FIRST + 16);
        assert_eq!(of(1024).all, 2048);
        assert_eq!(PeerLinks::for_memory(None, None), of(4));
    }

    #[test]
    fn relays_share_what_one_takes() {
        let links = PeerLinks::for_memory(Some(4 * GIB), None);
        assert_eq!(links.from_each(0), links.to_each);
        assert_eq!(links.from_each(2), 69);
        assert_eq!(links.from_each(31), 4);
        assert_eq!(links.from_each(10_000), 1);
        for relays in 1..=31 {
            assert!(relays * links.from_each(relays) + FIRST <= links.all.max(relays + FIRST));
        }
        // A setting only ever makes it fewer.
        let set = PeerLinks::for_memory(Some(4 * GIB), Some(3));
        assert_eq!((set.to_each, set.from_each(2)), (3, 3));
        let set = PeerLinks::for_memory(Some(4 * GIB), Some(512));
        assert_eq!(set, links);
    }

    #[test]
    fn the_memory_is_read_where_the_system_says_it() {
        let meminfo = "MemTotal:       16384 kB\nMemFree: 1 kB\n";
        assert_eq!(total_of(meminfo), Some(16 * 1024 * 1024));
        assert_eq!(total_of("MemTotal: lots\n"), None);
        if cfg!(target_os = "linux") {
            assert!(memory().is_some_and(|bytes| bytes > 1024 * 1024));
        }
    }
}
