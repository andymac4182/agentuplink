/// Absent generations are the original wire format, never a wildcard.
pub(super) fn owns<Generation: Eq>(
    same_machine: bool,
    linked: Option<Generation>,
    current: Option<Generation>,
) -> bool {
    same_machine && linked == current
}
