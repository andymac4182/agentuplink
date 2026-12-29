#[path = "../../../crates/tunnel-rush/src/reservation.rs"]
mod reservation;

#[kani::proof]
fn reserves_the_first_eligible_slot_without_overflow() {
    let next: u64 = kani::any();
    let earliest: u64 = kani::any();
    let at: u64 = kani::any();
    let last: u64 = kani::any();
    let between: u64 = kani::any();
    let result = reservation::advance(next, earliest, at, last, between);
    let slot = if next < earliest { earliest } else { next };
    let successor = u128::from(slot) + u128::from(between);
    let fits = successor <= u128::from(u64::MAX);
    let allowed = slot <= last && at <= last && fits;
    assert_eq!(result.map(u128::from), allowed.then_some(successor));

    kani::cover!(allowed && earliest > next && slot < at);
    kani::cover!(allowed && slot == last);
    kani::cover!(next > last && at <= last && fits);
    kani::cover!(at > last && slot <= last && fits);
    kani::cover!(slot <= last && at <= last && !fits);
}
