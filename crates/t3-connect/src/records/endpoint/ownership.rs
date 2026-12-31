/// Only an existing managed link without a device record may adopt its
/// pre-upgrade address. A missing link must never adopt a catalog entry.
#[derive(Clone, Copy)]
pub(super) enum Binding<Id> {
    Legacy,
    Assigned(Id),
    Unavailable,
}

pub(super) fn owns<Id: Eq>(managed: bool, binding: Binding<Id>, device: Id) -> bool {
    managed
        && match binding {
            Binding::Legacy => true,
            Binding::Assigned(expected) => expected == device,
            Binding::Unavailable => false,
        }
}
