//! Pure, single-owner state transitions for one RESP2 Pub/Sub connection.

/// The one subscription family allowed on a dedicated socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PubSubMode {
    /// Channel messages: `message`, `subscribe`, and `unsubscribe` arrays.
    Channels,
    /// Pattern messages: `pmessage`, `psubscribe`, and `punsubscribe` arrays.
    Patterns,
    /// Shard messages: `smessage`, `ssubscribe`, and `sunsubscribe` arrays.
    Shards,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Action {
    Subscribe,
    Unsubscribe,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum FrameKind {
    Subscribed,
    Unsubscribed,
    Message,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    action: Action,
    remaining: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Fresh,
    Selected {
        mode: PubSubMode,
        active: usize,
        pending: Option<Pending>,
    },
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Begin {
        mode: PubSubMode,
        action: Action,
        acknowledgements: usize,
    },
    Acknowledged {
        mode: PubSubMode,
        action: Action,
        active: usize,
    },
    Message {
        mode: PubSubMode,
    },
    Failed,
}

#[must_use]
pub(crate) fn transition(state: State, event: Event, maximum: usize) -> Option<State> {
    match (state, event) {
        (_, Event::Failed) => Some(State::Closed),
        (
            State::Fresh,
            Event::Begin {
                mode,
                action: Action::Subscribe,
                acknowledgements,
            },
        ) if acknowledgements > 0 && acknowledgements <= maximum => Some(State::Selected {
            mode,
            active: 0,
            pending: Some(Pending {
                action: Action::Subscribe,
                remaining: acknowledgements,
            }),
        }),
        (
            State::Selected {
                mode: current,
                active,
                pending: None,
            },
            Event::Begin {
                mode,
                action,
                acknowledgements,
            },
        ) if current == mode
            && acknowledgements > 0
            && acknowledgements <= maximum
            && (action == Action::Unsubscribe
                || active.saturating_add(acknowledgements) <= maximum) =>
        {
            Some(State::Selected {
                mode,
                active,
                pending: Some(Pending {
                    action,
                    remaining: acknowledgements,
                }),
            })
        }
        (
            State::Selected {
                mode: current,
                active: _,
                pending: Some(pending),
            },
            Event::Acknowledged {
                mode,
                action,
                active,
            },
        ) if current == mode && pending.action == action && active <= maximum => {
            let remaining = pending.remaining.saturating_sub(1);
            Some(State::Selected {
                mode,
                active,
                pending: (remaining > 0).then_some(Pending { action, remaining }),
            })
        }
        (state @ State::Selected { mode: current, .. }, Event::Message { mode })
            if current == mode =>
        {
            Some(state)
        }
        _ => None,
    }
}

#[must_use]
pub(crate) fn command_name(mode: PubSubMode, action: Action) -> &'static str {
    match (mode, action) {
        (PubSubMode::Channels, Action::Subscribe) => "SUBSCRIBE",
        (PubSubMode::Channels, Action::Unsubscribe) => "UNSUBSCRIBE",
        (PubSubMode::Patterns, Action::Subscribe) => "PSUBSCRIBE",
        (PubSubMode::Patterns, Action::Unsubscribe) => "PUNSUBSCRIBE",
        (PubSubMode::Shards, Action::Subscribe) => "SSUBSCRIBE",
        (PubSubMode::Shards, Action::Unsubscribe) => "SUNSUBSCRIBE",
    }
}

#[must_use]
pub(crate) fn frame_kind(mode: PubSubMode, label: &[u8]) -> Option<FrameKind> {
    let names = match mode {
        PubSubMode::Channels => (
            b"subscribe".as_slice(),
            b"unsubscribe".as_slice(),
            b"message".as_slice(),
        ),
        PubSubMode::Patterns => (
            b"psubscribe".as_slice(),
            b"punsubscribe".as_slice(),
            b"pmessage".as_slice(),
        ),
        PubSubMode::Shards => (
            b"ssubscribe".as_slice(),
            b"sunsubscribe".as_slice(),
            b"smessage".as_slice(),
        ),
    };
    if label == names.0 {
        Some(FrameKind::Subscribed)
    } else if label == names.1 {
        Some(FrameKind::Unsubscribed)
    } else if label == names.2 {
        Some(FrameKind::Message)
    } else {
        None
    }
}
