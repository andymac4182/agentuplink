/// Next peer reservation balance if it fits the configured counter limit.
pub(super) fn next_charge(current: usize, requested: usize, maximum: usize) -> Option<usize> {
    current
        .checked_add(requested)
        .filter(|&next| next <= maximum)
}
