/// Different machine addresses can use one invitation. Callers sharing an
/// opening count once. A single uncertain or accepted attempt keeps the key.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Binding {
    Provisional(usize),
    Retained,
}

pub(super) enum Attempt {
    Started,
    NotSent,
    PossiblySent,
}

impl Binding {
    pub(super) fn after(self, attempt: Attempt) -> Self {
        match (self, attempt) {
            (Self::Provisional(n), Attempt::Started) => Self::Provisional(n + 1),
            (Self::Provisional(n), Attempt::NotSent) => Self::Provisional(n - 1),
            (Self::Retained, _) | (_, Attempt::PossiblySent) => Self::Retained,
        }
    }
}
