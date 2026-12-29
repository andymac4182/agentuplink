//! File descriptor floors for relay configuration diagnostics.

pub(super) fn own_listeners(serving: u64, refusals: u64, waiting: u64, masque: bool) -> u64 {
    serving
        .saturating_add(refusals)
        .saturating_add(waiting)
        .saturating_mul(2)
        .saturating_add(u64::from(masque))
}

pub(super) fn total(own: u64, public: u64, devices: u64) -> u64 {
    own.saturating_add(public).saturating_add(devices)
}
