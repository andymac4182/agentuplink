/// The incoming request would put its sender at least level with the largest
/// pending network, so evict from the sender rather than that other network.
pub(super) fn displace_from_sender(sender_pending: usize, largest_pending: usize) -> bool {
    sender_pending >= largest_pending.saturating_sub(1)
}
