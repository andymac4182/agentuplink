pub(super) trait MembershipVersion {
    fn version(&self) -> u64;
}

/// What this process may assert about its confirmed publication.
///
/// A persisted confirmation never reconstitutes monotonic freshness after a
/// process restart: only a publication acknowledged by this process carries a
/// monotonic deadline, so a deadline without a confirmation cannot exist.
/// `Fresh` means "holds this process's deadline"; whether that deadline and
/// the wall-clock expiry still leave the response margin is a clock reading
/// taken by each checkpoint, not a phase.
pub(super) enum Publication<C, D> {
    /// No confirmed round for the approved inventory.
    Unpublished,
    /// A confirmation persisted by an earlier process. It is kept on disk
    /// unchanged but authorizes nothing here.
    ConfirmedButStale(C),
    /// A round this process published and durably confirmed.
    Fresh { confirmation: C, deadline: D },
    /// A durable write failed. Absorbing: this engine releases nothing more.
    Fatal,
}

pub(super) enum PublicationEvent<C, D> {
    /// Every node acknowledged a reserved round inside its fixed lifetime.
    Confirmed { confirmation: C, deadline: D },
    /// A durable state replacement failed.
    PersistenceFailed,
}

/// The event is not allowed in the current publication phase.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct IllegalTransition;

impl<C: MembershipVersion, D> Publication<C, D> {
    /// The phase a newly opened engine starts in.
    pub(super) fn restored(confirmed: Option<C>) -> Self {
        match confirmed {
            None => Self::Unpublished,
            Some(confirmation) => Self::ConfirmedButStale(confirmation),
        }
    }

    /// The confirmation the durable state carries in this phase.
    pub(super) fn confirmation(&self) -> Option<&C> {
        match self {
            Self::Unpublished | Self::Fatal => None,
            Self::ConfirmedButStale(confirmation) | Self::Fresh { confirmation, .. } => {
                Some(confirmation)
            }
        }
    }

    /// The only place the publication phase changes.
    pub(super) fn transition(
        &mut self,
        event: PublicationEvent<C, D>,
    ) -> std::result::Result<(), IllegalTransition> {
        let next = match (&*self, event) {
            (Self::Fatal, _) => return Err(IllegalTransition),
            (_, PublicationEvent::PersistenceFailed) => Self::Fatal,
            (
                current,
                PublicationEvent::Confirmed {
                    confirmation,
                    deadline,
                },
            ) => {
                // A confirmation never moves backwards or repeats a version.
                if current
                    .confirmation()
                    .is_some_and(|old| old.version() >= confirmation.version())
                {
                    return Err(IllegalTransition);
                }
                Self::Fresh {
                    confirmation,
                    deadline,
                }
            }
        };
        *self = next;
        Ok(())
    }
}
