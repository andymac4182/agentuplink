#[path = "../../../crates/tunnel-transport/src/log_limit.rs"]
mod log_limit;

#[kani::proof]
fn refusal_log_window_preserves_time_and_burst() {
    let word: u64 = kani::any();
    let now: u64 = kani::any();
    let window: u64 = kani::any();
    let burst: u32 = kani::any();
    const COUNT_RANGE: u64 = 1 << 24;
    const TIME_RANGE: u64 = 1 << 40;
    kani::assume(now < TIME_RANGE);
    kani::assume(u64::from(burst) < COUNT_RANGE);

    let old_start = word / COUNT_RANGE;
    let old_count = word % COUNT_RANGE;
    let expired = now.saturating_sub(old_start) >= window;
    let (expected_start, used) = if expired {
        (now, 0)
    } else {
        (old_start, old_count)
    };
    let output = log_limit::admit_window(word, now, window, burst);
    let decoded = output.map(|next| (next / COUNT_RANGE, next % COUNT_RANGE));
    let allowed = used < u64::from(burst);
    assert_eq!(decoded, allowed.then_some((expected_start, used + 1)));
    if let Some((_, count)) = decoded {
        assert!(count > 0 && count <= u64::from(burst));
    }

    kani::cover!(expired && allowed && old_count > 0 && now > old_start);
    kani::cover!(!expired && allowed && used > 0 && now < old_start);
    kani::cover!(!expired && !allowed && burst > 0 && used == u64::from(burst));
    kani::cover!(expired && !allowed && burst == 0);
}
