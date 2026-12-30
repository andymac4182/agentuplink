//! Pure, single-owner state transitions for one RESP2 Pub/Sub connection.

/// A Redis Pub/Sub subscription family on one dedicated socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PubSubMode {
    /// Channel messages: `message`, `subscribe`, and `unsubscribe` arrays.
    Channels,
    /// Pattern messages: `pmessage`, `psubscribe`, and `punsubscribe` arrays.
    Patterns,
    /// Shard messages: `smessage`, `ssubscribe`, and `sunsubscribe` arrays.
    Shards,
}

/// Name for `PubSubMode` when referring to one independently counted family.
pub type PubSubFamily = PubSubMode;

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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct WireCounts {
    pub(crate) channels: usize,
    pub(crate) patterns: usize,
    pub(crate) shards: usize,
}

impl WireCounts {
    /// The count Redis reports in an acknowledgement from `family`.
    pub(crate) fn for_family(self, family: PubSubMode) -> usize {
        match family {
            PubSubMode::Channels | PubSubMode::Patterns => {
                self.channels.saturating_add(self.patterns)
            }
            PubSubMode::Shards => self.shards,
        }
    }

    pub(crate) fn admits(self, additions: usize, maximum: usize) -> bool {
        self.channels
            .checked_add(self.patterns)
            .and_then(|count| count.checked_add(self.shards))
            .and_then(|count| count.checked_add(additions))
            .is_some_and(|count| count <= maximum)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Active {
    channels: Vec<Vec<u8>>,
    patterns: Vec<Vec<u8>>,
    shards: Vec<Vec<u8>>,
}

impl Active {
    fn family(&self, family: PubSubMode) -> &[Vec<u8>] {
        match family {
            PubSubMode::Channels => &self.channels,
            PubSubMode::Patterns => &self.patterns,
            PubSubMode::Shards => &self.shards,
        }
    }

    fn family_mut(&mut self, family: PubSubMode) -> &mut Vec<Vec<u8>> {
        match family {
            PubSubMode::Channels => &mut self.channels,
            PubSubMode::Patterns => &mut self.patterns,
            PubSubMode::Shards => &mut self.shards,
        }
    }

    pub(crate) fn counts(&self) -> WireCounts {
        WireCounts {
            channels: self.channels.len(),
            patterns: self.patterns.len(),
            shards: self.shards.len(),
        }
    }

    fn contains(&self, family: PubSubMode, target: &[u8]) -> bool {
        self.family(family)
            .iter()
            .any(|name| name.as_slice() == target)
    }

    fn insert(&mut self, family: PubSubMode, target: Vec<u8>) {
        if !self.contains(family, &target) {
            self.family_mut(family).push(target);
        }
    }

    fn remove(&mut self, family: PubSubMode, target: &[u8]) {
        let names = self.family_mut(family);
        if let Some(at) = names.iter().position(|name| name.as_slice() == target) {
            names.swap_remove(at);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Expected {
    Ordered { targets: Vec<Vec<u8>>, next: usize },
    All(Vec<Vec<u8>>),
    EmptyNull(bool),
}

impl Expected {
    pub(crate) fn acknowledgements(&self) -> usize {
        match self {
            Self::Ordered { targets, next } => targets.len().saturating_sub(*next),
            Self::All(remaining) => remaining.len(),
            Self::EmptyNull(waiting) => usize::from(*waiting),
        }
    }

    pub(crate) fn accept(&mut self, target: Option<Vec<u8>>) -> Option<(Option<Vec<u8>>, bool)> {
        match self {
            Self::Ordered { targets, next } => {
                let actual = target.as_ref()?;
                if targets.get(*next)?.as_slice() != actual.as_slice() {
                    return None;
                }
                *next += 1;
                let done = *next == targets.len();
                Some((target, done))
            }
            Self::All(remaining) => {
                let actual = target.as_ref()?;
                let at = remaining
                    .iter()
                    .position(|expected| expected.as_slice() == actual.as_slice())?;
                remaining.swap_remove(at);
                Some((target, remaining.is_empty()))
            }
            Self::EmptyNull(waiting) => {
                if !*waiting || target.is_some() {
                    return None;
                }
                *waiting = false;
                Some((None, true))
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    family: PubSubMode,
    action: Action,
    expected: Expected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum State {
    Fresh,
    Selected {
        active: Active,
        pending: Option<Pending>,
    },
    Closed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Event {
    Begin {
        family: PubSubMode,
        action: Action,
        targets: Vec<Vec<u8>>,
    },
    Acknowledged {
        family: PubSubMode,
        action: Action,
        target: Option<Vec<u8>>,
        count: usize,
    },
    Message {
        family: PubSubMode,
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
                family,
                action,
                targets,
            },
        ) => begin(Active::default(), family, action, targets, maximum),
        (
            State::Selected {
                active,
                pending: None,
            },
            Event::Begin {
                family,
                action,
                targets,
            },
        ) => begin(active, family, action, targets, maximum),
        (
            State::Selected {
                mut active,
                pending: Some(mut pending),
            },
            Event::Acknowledged {
                family,
                action,
                target,
                count,
            },
        ) if pending.family == family && pending.action == action => {
            let (target, done) = pending.expected.accept(target)?;
            if let Some(target) = target {
                match action {
                    Action::Subscribe => active.insert(family, target),
                    Action::Unsubscribe => active.remove(family, &target),
                }
            }
            if count != active.counts().for_family(family) {
                return None;
            }
            Some(State::Selected {
                active,
                pending: (!done).then_some(pending),
            })
        }
        (State::Selected { active, pending }, Event::Message { family })
            if !active.family(family).is_empty() =>
        {
            Some(State::Selected { active, pending })
        }
        _ => None,
    }
}

fn begin(
    active: Active,
    family: PubSubMode,
    action: Action,
    targets: Vec<Vec<u8>>,
    maximum: usize,
) -> Option<State> {
    if targets.len() > maximum || (action == Action::Subscribe && targets.is_empty()) {
        return None;
    }

    if action == Action::Subscribe {
        let mut additions = 0usize;
        for (at, target) in targets.iter().enumerate() {
            if active.contains(family, target) || targets[..at].iter().any(|prior| prior == target)
            {
                continue;
            }
            additions = additions.saturating_add(1);
        }
        if !active.counts().admits(additions, maximum) {
            return None;
        }
    }

    let expected = match (action, targets.is_empty()) {
        (Action::Subscribe, _) | (Action::Unsubscribe, false) => {
            Expected::Ordered { targets, next: 0 }
        }
        (Action::Unsubscribe, true) => {
            let active_family = active.family(family);
            if active_family.is_empty() {
                Expected::EmptyNull(true)
            } else {
                Expected::All(active_family.to_vec())
            }
        }
    };
    if expected.acknowledgements() > maximum {
        return None;
    }

    Some(State::Selected {
        active,
        pending: Some(Pending {
            family,
            action,
            expected,
        }),
    })
}

#[must_use]
pub(crate) fn command_name(family: PubSubMode, action: Action) -> &'static str {
    match (family, action) {
        (PubSubMode::Channels, Action::Subscribe) => "SUBSCRIBE",
        (PubSubMode::Channels, Action::Unsubscribe) => "UNSUBSCRIBE",
        (PubSubMode::Patterns, Action::Subscribe) => "PSUBSCRIBE",
        (PubSubMode::Patterns, Action::Unsubscribe) => "PUNSUBSCRIBE",
        (PubSubMode::Shards, Action::Subscribe) => "SSUBSCRIBE",
        (PubSubMode::Shards, Action::Unsubscribe) => "SUNSUBSCRIBE",
    }
}

#[must_use]
pub(crate) fn frame_kind(label: &[u8]) -> Option<(PubSubMode, FrameKind)> {
    if label == b"subscribe" {
        Some((PubSubMode::Channels, FrameKind::Subscribed))
    } else if label == b"unsubscribe" {
        Some((PubSubMode::Channels, FrameKind::Unsubscribed))
    } else if label == b"message" {
        Some((PubSubMode::Channels, FrameKind::Message))
    } else if label == b"psubscribe" {
        Some((PubSubMode::Patterns, FrameKind::Subscribed))
    } else if label == b"punsubscribe" {
        Some((PubSubMode::Patterns, FrameKind::Unsubscribed))
    } else if label == b"pmessage" {
        Some((PubSubMode::Patterns, FrameKind::Message))
    } else if label == b"ssubscribe" {
        Some((PubSubMode::Shards, FrameKind::Subscribed))
    } else if label == b"sunsubscribe" {
        Some((PubSubMode::Shards, FrameKind::Unsubscribed))
    } else if label == b"smessage" {
        Some((PubSubMode::Shards, FrameKind::Message))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn begin(family: PubSubMode, action: Action, targets: &[&[u8]]) -> Event {
        Event::Begin {
            family,
            action,
            targets: targets.iter().map(|target| target.to_vec()).collect(),
        }
    }

    fn ack(family: PubSubMode, action: Action, target: Option<&[u8]>, count: usize) -> Event {
        Event::Acknowledged {
            family,
            action,
            target: target.map(|target| target.to_vec()),
            count,
        }
    }

    #[test]
    fn mixed_families_keep_global_and_shard_counts_distinct() {
        let state = transition(
            State::Fresh,
            begin(PubSubMode::Channels, Action::Subscribe, &[b"news"]),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            ack(PubSubMode::Channels, Action::Subscribe, Some(b"news"), 1),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            begin(PubSubMode::Patterns, Action::Subscribe, &[b"orders:*"]),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            ack(
                PubSubMode::Patterns,
                Action::Subscribe,
                Some(b"orders:*"),
                2,
            ),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            begin(PubSubMode::Shards, Action::Subscribe, &[b"{orders}:one"]),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            ack(
                PubSubMode::Shards,
                Action::Subscribe,
                Some(b"{orders}:one"),
                1,
            ),
            8,
        )
        .unwrap();

        let State::Selected {
            active,
            pending: None,
        } = state
        else {
            panic!("all three mixed-family acknowledgements should be complete");
        };
        assert_eq!(
            active.counts(),
            WireCounts {
                channels: 1,
                patterns: 1,
                shards: 1
            }
        );
        assert_eq!(active.counts().for_family(PubSubMode::Channels), 2);
        assert_eq!(active.counts().for_family(PubSubMode::Patterns), 2);
        assert_eq!(active.counts().for_family(PubSubMode::Shards), 1);
    }

    #[test]
    fn family_wide_unsubscribe_accepts_unordered_names_and_tracks_each_count() {
        let state = transition(
            State::Fresh,
            begin(PubSubMode::Channels, Action::Subscribe, &[b"one", b"two"]),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            ack(PubSubMode::Channels, Action::Subscribe, Some(b"one"), 1),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            ack(PubSubMode::Channels, Action::Subscribe, Some(b"two"), 2),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            begin(PubSubMode::Patterns, Action::Subscribe, &[b"orders:*"]),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            ack(
                PubSubMode::Patterns,
                Action::Subscribe,
                Some(b"orders:*"),
                3,
            ),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            begin(PubSubMode::Channels, Action::Unsubscribe, &[]),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            ack(PubSubMode::Channels, Action::Unsubscribe, Some(b"two"), 2),
            8,
        )
        .unwrap();
        let state = transition(
            state,
            ack(PubSubMode::Channels, Action::Unsubscribe, Some(b"one"), 1),
            8,
        )
        .unwrap();

        let State::Selected {
            active,
            pending: None,
        } = state
        else {
            panic!("all unsubscribe acknowledgements should be complete");
        };
        assert_eq!(
            active.counts(),
            WireCounts {
                channels: 0,
                patterns: 1,
                shards: 0
            }
        );
    }

    #[test]
    fn empty_family_unsubscribe_requires_one_null_ack() {
        for family in [
            PubSubMode::Channels,
            PubSubMode::Patterns,
            PubSubMode::Shards,
        ] {
            let state =
                transition(State::Fresh, begin(family, Action::Unsubscribe, &[]), 1).unwrap();
            let state = transition(state, ack(family, Action::Unsubscribe, None, 0), 1).unwrap();
            assert!(matches!(
                state,
                State::Selected {
                    active: Active { .. },
                    pending: None
                }
            ));
        }
        assert!(
            transition(
                State::Fresh,
                begin(PubSubMode::Channels, Action::Unsubscribe, &[]),
                0,
            )
            .is_none()
        );
    }

    #[test]
    fn empty_channel_unsubscribe_counts_patterns_but_empty_shard_count_stays_zero() {
        let state = transition(
            State::Fresh,
            begin(PubSubMode::Patterns, Action::Subscribe, &[b"orders:*"]),
            4,
        )
        .unwrap();
        let state = transition(
            state,
            ack(
                PubSubMode::Patterns,
                Action::Subscribe,
                Some(b"orders:*"),
                1,
            ),
            4,
        )
        .unwrap();
        let state = transition(
            state,
            begin(PubSubMode::Channels, Action::Unsubscribe, &[]),
            4,
        )
        .unwrap();
        let state = transition(
            state,
            ack(PubSubMode::Channels, Action::Unsubscribe, None, 1),
            4,
        )
        .unwrap();
        let state = transition(
            state,
            begin(PubSubMode::Shards, Action::Unsubscribe, &[]),
            4,
        )
        .unwrap();
        let state = transition(
            state,
            ack(PubSubMode::Shards, Action::Unsubscribe, None, 0),
            4,
        )
        .unwrap();
        assert!(matches!(
            state,
            State::Selected { active, pending: None }
                if active.counts() == (WireCounts { channels: 0, patterns: 1, shards: 0 })
        ));
    }

    #[test]
    fn acknowledgement_target_order_count_and_active_bound_are_checked() {
        let state = transition(
            State::Fresh,
            begin(PubSubMode::Channels, Action::Subscribe, &[b"one", b"two"]),
            4,
        )
        .unwrap();
        assert!(
            transition(
                state.clone(),
                ack(PubSubMode::Channels, Action::Subscribe, Some(b"two"), 1),
                4,
            )
            .is_none()
        );
        assert!(
            transition(
                state,
                ack(PubSubMode::Channels, Action::Subscribe, Some(b"one"), 2),
                4,
            )
            .is_none()
        );
        assert!(
            transition(
                State::Fresh,
                begin(PubSubMode::Channels, Action::Subscribe, &[b"one", b"two"]),
                1,
            )
            .is_none()
        );
    }

    #[test]
    fn duplicate_targets_still_need_each_ack_but_charge_one_active_name() {
        let family = PubSubMode::Patterns;
        let mut state = State::Fresh;
        for name in [b"a", b"b"] {
            state = transition(state, begin(family, Action::Subscribe, &[name, name]), 2).unwrap();
            let count = if name == b"a" { 1 } else { 2 };
            for last in [false, true] {
                state = transition(state, ack(family, Action::Subscribe, Some(name), count), 2)
                    .unwrap();
                assert!(matches!(&state, State::Selected { active, pending }
                    if active.counts().patterns == count && pending.is_none() == last));
            }
        }
        assert!(transition(state, begin(family, Action::Subscribe, &[b"c"]), 2).is_none());
    }

    #[test]
    fn command_labels_and_mixed_frame_labels_are_exact() {
        assert_eq!(
            command_name(PubSubMode::Channels, Action::Unsubscribe),
            "UNSUBSCRIBE"
        );
        assert_eq!(
            command_name(PubSubMode::Patterns, Action::Unsubscribe),
            "PUNSUBSCRIBE"
        );
        assert_eq!(
            command_name(PubSubMode::Shards, Action::Unsubscribe),
            "SUNSUBSCRIBE"
        );
        assert_eq!(
            frame_kind(b"pmessage"),
            Some((PubSubMode::Patterns, FrameKind::Message))
        );
        assert_eq!(
            frame_kind(b"sunsubscribe"),
            Some((PubSubMode::Shards, FrameKind::Unsubscribed))
        );
        assert_eq!(frame_kind(b"unknown"), None);
    }

    #[test]
    fn a_message_requires_an_active_subscription_in_its_own_family() {
        let state = transition(
            State::Fresh,
            begin(PubSubMode::Patterns, Action::Subscribe, &[b"orders:*"]),
            4,
        )
        .unwrap();
        let state = transition(
            state,
            ack(
                PubSubMode::Patterns,
                Action::Subscribe,
                Some(b"orders:*"),
                1,
            ),
            4,
        )
        .unwrap();
        assert!(
            transition(
                state.clone(),
                Event::Message {
                    family: PubSubMode::Channels,
                },
                4,
            )
            .is_none()
        );
        assert!(
            transition(
                state,
                Event::Message {
                    family: PubSubMode::Patterns,
                },
                4,
            )
            .is_some()
        );
    }
}
