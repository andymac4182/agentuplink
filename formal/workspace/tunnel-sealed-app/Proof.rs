#[path = "../../../crates/tunnel-sealed-app/src/machines/binding.rs"]
mod binding;

use binding::{Attempt, Binding};

#[kani::proof]
fn a_binding_is_retained_after_any_possible_send() {
    let openings: usize = kani::any();
    kani::assume(openings < usize::MAX);
    let new_opening = Binding::Provisional(openings).after(Attempt::Started);

    assert_eq!(new_opening, Binding::Provisional(openings + 1));
    assert_eq!(
        new_opening.after(Attempt::NotSent),
        Binding::Provisional(openings)
    );
    let retained = new_opening.after(Attempt::PossiblySent);
    assert_eq!(retained, Binding::Retained);
    let next = match kani::any::<u8>() {
        0 => Attempt::Started,
        1 => Attempt::NotSent,
        _ => Attempt::PossiblySent,
    };
    assert_eq!(retained.after(next), Binding::Retained);

    kani::cover!(openings == 0 && new_opening.after(Attempt::NotSent) == Binding::Provisional(0));
    kani::cover!(openings > 0 && new_opening.after(Attempt::NotSent) != Binding::Provisional(0));
    kani::cover!(openings == usize::MAX - 1 && retained == Binding::Retained);
}
