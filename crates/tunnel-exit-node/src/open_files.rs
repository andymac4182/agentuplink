//! How many files this program may have open.

/// Ask the system for more, for a command that serves many connections at
/// once.  macOS begins with 256, and every connection is one.  What the system
/// refuses stays as it was.
#[cfg(unix)]
pub(crate) fn ask_for_more() {
    use rustix::process::{Resource, Rlimit, getrlimit, setrlimit};

    /// macOS gives a program that asks this way no more than 10,240.
    const ENOUGH: u64 = 8192;
    let limit = getrlimit(Resource::Nofile);
    let wanted = limit.maximum.map_or(ENOUGH, |most| most.min(ENOUGH));
    if limit.current.is_some_and(|now| now < wanted) {
        let more = Rlimit {
            current: Some(wanted),
            maximum: limit.maximum,
        };
        let _ = setrlimit(Resource::Nofile, more);
    }
}

#[cfg(not(unix))]
pub(crate) const fn ask_for_more() {}
