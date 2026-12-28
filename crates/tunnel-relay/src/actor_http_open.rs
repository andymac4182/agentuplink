//! Reservations issued on the authenticated control socket. These let an
//! owner start the *same* catalog challenge as soon as it allocates an OPEN.
//! Nothing here is a grant. There is no reservation cache across sessions.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use tunnel_protocol::{AuthorizationChallenge, HttpOpenOffer, Open, Opened, http_open};

use super::{DeviceSession, M2Stream, RelayActor, SessionKey};

/// The local proxy ingress has a validated HTTP head at admission. A
/// forwarded admission arrives before its head, so its opening is what the
/// ingress relay said the head will be. Neither is trusted to be true: the
/// exit checks the actual method and body against the OPEN before it runs
/// anything. That a forwarded call is a CONNECT is never what the ingress said,
/// but the operation its caller was authorized for here.
pub(crate) enum HttpRoute<'a> {
    Local(HttpOpening),
    ObservedLocal(HttpOpening, &'a mut HttpDispatch),
    // Retain the peer edge until the handler can install its cleanup guard.
    Forwarded(
        String,
        HttpOpening,
        Option<super::PeerAdmissionCancellation>,
    ),
}

/// One OPEN attempt, borrowed by its future. A timeout before posting
/// the actor command or attempting the peer envelope is unambiguous.
/// Only an explicit no-OPEN reply can return a local attempt to Preparing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HttpDispatch {
    Preparing,
    Submitted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HttpOpening {
    Ordinary,
    Proxy,
    /// Opens a WebSocket: open for hours, and mostly quiet.
    WebSocket,
    BodylessRead,
    FixedPost(u64),
    /// A connection, which takes a grant of its own.
    Connect,
}

impl HttpOpening {
    /// What an ingress relay tells the owner about a forwarded request, or
    /// `None` when there is nothing the owner could use.
    pub(crate) fn peer_value(self) -> Option<String> {
        match self {
            Self::BodylessRead => Some("read".to_owned()),
            Self::FixedPost(len) => Some(format!("post={len}")),
            Self::WebSocket => Some("websocket".to_owned()),
            Self::Ordinary | Self::Proxy | Self::Connect => None,
        }
    }

    /// The opposite of [`Self::peer_value`]. Anything else is an ordinary
    /// opening, which is always correct and only slower.
    pub(crate) fn from_peer_value(value: &str) -> Self {
        match value {
            "read" => return Self::BodylessRead,
            "websocket" => return Self::WebSocket,
            _ => {}
        }
        let Some(len) = value.strip_prefix("post=") else {
            return Self::Ordinary;
        };
        match len.parse::<u64>() {
            // One spelling for each length, so no sign and no leading zero.
            Ok(parsed @ 1..) if parsed.to_string() == len => Self::FixedPost(parsed),
            _ => Self::Ordinary,
        }
    }

    /// Only the busy profile has enough guaranteed credit to allow an
    /// entire bounded POST. Leave every other write on ordinary admission.
    fn set_hint(
        self,
        open: &mut Open,
        profile: impl Into<http_open::Profile>,
    ) -> Option<http_open::InitialRequest> {
        let profile = profile.into();
        match self {
            Self::BodylessRead => {
                open.metadata.insert(
                    http_open::BODYLESS_READ_KEY.into(),
                    http_open::BODYLESS_READ.into(),
                );
            }
            Self::FixedPost(len)
                if profile.small_256()
                    && (1..=http_open::MAX_POST_BODY as u64).contains(&len)
                    && open.initial_receive_window >= http_open::POST_EARLY_BYTES as u64 =>
            {
                open.metadata
                    .insert(http_open::POST_BYTES_KEY.into(), len.to_string());
            }
            Self::FixedPost(len)
                if profile == http_open::Profile::Small256Uploads
                    && len > http_open::MAX_POST_BODY as u64 =>
            {
                open.metadata
                    .insert(http_open::UPLOAD_BYTES_KEY.into(), len.to_string());
            }
            _ => return None,
        }
        http_open::InitialRequest::from_open(open, profile)
    }
}

/// Stop speculating well before the ordinary two-second challenge timeout.
/// The exit enforces the actual dual-clock limit from *issuance*, including
/// time in both queues. It can always reject an expired reservation.
const USE_WITHIN: Duration = Duration::from_millis(500);

/// The same for an offer that the exit sent on its own, one a second, when
/// this exit's last trip was short. The trip, this wait and the catalog read
/// together stay inside the two seconds that the exit allows.
const USE_RENEWED_WITHIN: Duration = Duration::from_millis(1_200);
const SHORT_TRIP: Duration = Duration::from_millis(400);

/// The offers of one session, and whether its exit goes on making them.
#[derive(Default)]
pub(super) struct Reservations {
    offers: Offers,
    renewal: Renewal,
}

#[derive(Default)]
enum Offers {
    #[default]
    Disabled,
    Waiting {
        first: u64,
        profile: http_open::Profile,
    },
    Offered {
        stream_id: u64,
        generation: u64,
        anchor: String,
        received: Instant,
        usable: Duration,
        profile: http_open::Profile,
    },
}

/// `http-open-renew-v1` for one session.
#[derive(Default)]
enum Renewal {
    #[default]
    Disabled,
    Enabled {
        last_call: Option<Instant>,
        /// An OPEN whose answer is awaited to measure the trip.
        probe: Option<(u64, Instant)>,
        /// The last measured trip to the exit and back.
        trip: Option<Duration>,
    },
}

impl Reservations {
    #[cfg(test)]
    pub(super) fn negotiated(enabled: bool) -> Self {
        Self::negotiated_profile(enabled, false)
    }

    pub(super) fn negotiated_profile(
        enabled: bool,
        profile: impl Into<http_open::Profile>,
    ) -> Self {
        let offers = if enabled {
            Offers::Waiting {
                first: 1,
                profile: profile.into(),
            }
        } else {
            Offers::Disabled
        };
        Self {
            offers,
            renewal: Renewal::Disabled,
        }
    }

    pub(super) fn with_renewal(mut self, selected: bool) -> Self {
        if selected && self.enabled() {
            self.renewal = Renewal::Enabled {
                last_call: None,
                probe: None,
                trip: None,
            };
        }
        self
    }

    pub(super) const fn enabled(&self) -> bool {
        !matches!(self.offers, Offers::Disabled)
    }

    pub(super) const fn renews(&self) -> bool {
        matches!(self.renewal, Renewal::Enabled { .. })
    }

    const fn profile(&self) -> http_open::Profile {
        match &self.offers {
            Offers::Disabled => http_open::Profile::Standard,
            Offers::Waiting { profile, .. } | Offers::Offered { profile, .. } => *profile,
        }
    }

    pub(super) const fn large_profile(&self) -> bool {
        self.profile().small_256()
    }

    /// This barrier also covers an aborted handover on the same generation.
    /// A late reply for a stream declared before the barrier cannot re-arm it.
    pub(super) fn retire(&mut self, first: u64) {
        if self.enabled() {
            let profile = self.profile();
            self.offers = Offers::Waiting { first, profile };
        }
    }

    /// Called only for the first matching OPENED of a pending HTTP stream.
    pub(super) fn observe(&mut self, reply: &Opened, generation: u64, received: Instant) {
        if let Renewal::Enabled { probe, trip, .. } = &mut self.renewal
            && let Some((_, sent)) = probe.take_if(|(stream_id, _)| *stream_id == reply.stream_id)
        {
            *trip = received.checked_duration_since(sent);
        }
        let newer = match &self.offers {
            Offers::Disabled => false,
            Offers::Waiting { first, .. } => reply.stream_id >= *first,
            Offers::Offered { stream_id, .. } => reply.stream_id > *stream_id,
        };
        if newer && reply.http_open_generation == Some(generation) {
            self.offers = Offers::Offered {
                stream_id: reply.stream_id,
                generation,
                anchor: reply.message_id.clone(),
                received,
                usable: USE_WITHIN,
                profile: self.profile(),
            };
        }
    }

    /// An offer that the exit sent on its own. The control socket keeps their
    /// order and carries each once, so any that passes the barrier is newer.
    fn observe_renewed(&mut self, offer: &HttpOpenOffer, generation: u64, received: Instant) {
        let Renewal::Enabled { trip, .. } = self.renewal else {
            return;
        };
        let newer = match &self.offers {
            Offers::Disabled => false,
            Offers::Waiting { first, .. } => offer.stream_id >= *first,
            Offers::Offered { stream_id, .. } => offer.stream_id >= *stream_id,
        };
        if newer && offer.generation == generation {
            self.offers = Offers::Offered {
                stream_id: offer.stream_id,
                generation,
                anchor: offer.message_id.clone(),
                received,
                usable: if trip.is_some_and(|trip| trip <= SHORT_TRIP) {
                    USE_RENEWED_WITHIN
                } else {
                    USE_WITHIN
                },
                profile: self.profile(),
            };
        }
    }

    /// Note a call that can use an offer. True when the exit had another one
    /// within the time that it would go on for: a caller who comes back. One
    /// call to each of many exits then costs none of them a message.
    fn called(&mut self, stream_id: u64, now: Instant) -> bool {
        let Renewal::Enabled {
            last_call, probe, ..
        } = &mut self.renewal
        else {
            return false;
        };
        if probe
            .is_none_or(|(_, sent)| now.saturating_duration_since(sent) > http_open::MAX_LIFETIME)
        {
            *probe = Some((stream_id, now));
        }
        last_call
            .replace(now)
            .is_some_and(|last| now.saturating_duration_since(last) < http_open::RENEW_FOR)
    }

    pub(super) fn offer(&self, id: u64, current: u64, now: Instant) -> Option<(&str, Instant)> {
        let Offers::Offered {
            stream_id,
            generation,
            anchor,
            received,
            usable,
            ..
        } = &self.offers
        else {
            return None;
        };
        (*generation == current
            && id > *stream_id
            && id - *stream_id <= http_open::SLOTS
            && now.checked_duration_since(*received)? < *usable)
            .then_some((anchor, *received))
    }
}

/// Exits that this relay follows at once, so at most this many of their
/// offers a second reach it, however many exits are connected.
pub(super) const MAX_WARM_EXITS: usize = 1_024;

/// The exits asked to go on making offers, each until a moment after its last
/// such call. A full table asks no other exit, which is only slower for it.
#[derive(Debug)]
pub(super) struct WarmExits<K> {
    until: BTreeMap<K, Instant>,
    /// No entry ends before this, so a full table is not searched in vain.
    first_end: Option<Instant>,
}

impl<K> Default for WarmExits<K> {
    fn default() -> Self {
        Self {
            until: BTreeMap::new(),
            first_end: None,
        }
    }
}

impl<K: Clone + Ord> WarmExits<K> {
    /// Whether there is room to ask this exit, which then holds a place.
    pub(super) fn ask(&mut self, key: &K, now: Instant) -> bool {
        // The exit's last offer can still be on its way when it stops.
        let end = now + http_open::RENEW_FOR + http_open::MAX_LIFETIME;
        if let Some(until) = self.until.get_mut(key) {
            *until = end;
            return true;
        }
        if self.until.len() >= MAX_WARM_EXITS {
            if self.first_end.is_some_and(|first| now < first) {
                return false;
            }
            self.until.retain(|_, until| *until > now);
            self.first_end = self.until.values().min().copied();
            if self.until.len() >= MAX_WARM_EXITS {
                return false;
            }
        }
        self.first_end = Some(self.first_end.map_or(end, |first| first.min(end)));
        self.until.insert(key.clone(), end);
        true
    }

    /// Whether an offer from this exit was asked for.
    pub(super) fn holds(&self, key: &K, now: Instant) -> bool {
        self.until.get(key).is_some_and(|until| *until > now)
    }

    pub(super) fn forget(&mut self, key: &K) {
        self.until.remove(key);
    }
}

/// A queued FORGET can reach the exit before the last data ACK. Charge the
/// slot until the exit crosses both barriers. This set holds only session-
/// unique IDs, never the stream, grant, replay or terminal evidence. A hint
/// can release a charged slot but cannot acknowledge or mutate a live stream.
#[derive(Default)]
pub(super) enum ReclaimWindow {
    #[default]
    Disabled,
    Enabled {
        pending: BTreeSet<u64>,
        /// HTTP terminal ACK is an explicit subfeature of reclaim.  Keep the
        /// decision beside the reclaim window so WELCOME and publication use
        /// the same exact session-local negotiation result.
        terminal_ack: bool,
    },
}

impl ReclaimWindow {
    pub(super) fn negotiate(large: bool, features: &[String]) -> Self {
        let reclaim = large && http_open::advertised_once(features, http_open::RECLAIM_FEATURE);
        if reclaim {
            Self::Enabled {
                pending: BTreeSet::new(),
                terminal_ack: http_open::advertised_once(features, http_open::TERMINAL_ACK_FEATURE),
            }
        } else {
            Self::Disabled
        }
    }

    pub(super) const fn enabled(&self) -> bool {
        matches!(self, Self::Enabled { .. })
    }

    pub(super) const fn terminal_ack_enabled(&self) -> bool {
        matches!(
            self,
            Self::Enabled {
                terminal_ack: true,
                ..
            }
        )
    }

    pub(super) fn full(&self, retained: usize) -> bool {
        matches!(self, Self::Enabled { pending, .. }
            if retained.saturating_add(pending.len()) >= http_open::MAX_RECLAIM_PENDING)
    }

    /// Called only when an admitted HTTP stream leaves the retained table.
    /// The admission check bounds the sum of both tables, so this transfers
    /// one existing charge. A rejected OPEN has no remote stream to free.
    pub(super) fn retire(&mut self, stream_id: u64) {
        if let Self::Enabled { pending, .. } = self {
            debug_assert!(pending.len() < http_open::MAX_RECLAIM_PENDING);
            pending.insert(stream_id);
        }
    }

    pub(super) fn release(&mut self, stream_ids: &[u64]) -> usize {
        let Self::Enabled { pending, .. } = self else {
            return 0;
        };
        let before = pending.len();
        for id in stream_ids {
            pending.remove(id);
        }
        before - pending.len()
    }
}

impl DeviceSession {
    pub(super) fn wake_http_admission(&mut self) {
        if let Some(waiting) = self.http_retirement.take() {
            waiting.cancel();
        }
    }

    /// Stream IDs are allocated once, even if OPEN fails to enter the writer.
    /// That allocation consumes the slot. Never switch to a new stream on a
    /// delivery error, and never treat the offer as an admission acknowledgement.
    pub(super) fn reserve_http_open(
        &mut self,
        open: &mut Open,
        opening: HttpOpening,
        digest: &str,
        revision: u64,
        warm: &mut WarmExits<SessionKey>,
    ) -> Option<(AuthorizationChallenge, Instant, http_open::InitialRequest)> {
        if !self.http_openings.enabled() {
            return None;
        }
        // The ordinary first OPEN also needs this hint so its OPENED can
        // offer slots. Other routes and unbounded uploads get no hint.
        let shape = opening.set_hint(open, self.http_openings.profile())?;
        let now = Instant::now();
        // Before the nonce below, which hashes all the metadata.
        if self.http_openings.called(open.stream_id, now) && warm.ask(&self.key, now) {
            open.metadata
                .insert(http_open::RENEW_KEY.into(), http_open::RENEW.into());
        }
        let (anchor, received) = self
            .http_openings
            .offer(open.stream_id, self.generation, now)?;
        open.metadata
            .insert(http_open::RESERVATION.into(), anchor.into());
        let nonce = http_open::nonce(open, self.owner_id(), self.generation);
        Some((
            AuthorizationChallenge::new(
                anchor,
                &open.session_id,
                open.epoch,
                open.stream_id,
                &open.message_id,
                nonce,
                &open.service_id,
                digest,
                revision,
            ),
            received,
            shape,
        ))
    }

    pub(super) fn observe_http_offer(&mut self, reply: &Opened) {
        if !RelayActor::rotation_frozen(self)
            && self.streams.get(&reply.stream_id).is_some_and(|stream| {
                stream.admission.open_pending()
                    && !stream.closed.is_cancelled()
                    && !stream.terminal
                    && stream.open_message_id == reply.reply_to
                    && stream.operation_id == reply.operation_id
                    && stream
                        .http
                        .as_ref()
                        .is_some_and(|http| http.is_http_forward())
            })
        {
            self.http_openings
                .observe(reply, self.generation, Instant::now());
        }
    }
}

/// What an `HTTP_OPEN_OFFER` was, for the actor to act on.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RenewedOffer {
    /// Kept, or late in a way that an honest exit can be.
    Taken,
    Unexpected,
}

impl DeviceSession {
    pub(super) fn take_renewed_offer(
        &mut self,
        offer: &HttpOpenOffer,
        asked: bool,
        now: Instant,
    ) -> RenewedOffer {
        if !self.http_openings.renews() || offer.stream_id >= self.next_stream_id {
            return RenewedOffer::Unexpected;
        }
        if asked && !RelayActor::rotation_frozen(self) {
            self.http_openings
                .observe_renewed(offer, self.generation, now);
        }
        RenewedOffer::Taken
    }
}

impl M2Stream {
    /// Call once this stream can sequence no more request DATA, and before
    /// its `closed` token is cancelled. The exit cannot have started a
    /// handler for a request of which neither a byte nor the FIN was ever
    /// sequenced, whatever the OPEN's own fate. A filesystem stream has no such status.
    pub(super) fn publish_if_unsent(&self) {
        let sent = self
            .sequence
            .direction(tunnel_protocol::Direction::RelayToConnector);
        if sent.sent_bytes() == 0
            && !matches!(sent.send_terminal(), Some(tunnel_protocol::Terminal::Fin))
            && let Some(http) = self.http.as_ref().filter(|http| http.is_http_forward())
        {
            http.publish_unsent();
        }
    }

    /// Only this negotiated path can send before OPENED. Keep two frame
    /// positions for an ordered FIN and a following cancellation RESET.
    pub(super) fn early_http_room(&self, bytes: usize) -> bool {
        if !self.admission.open_pending() {
            return true;
        }
        let Some(shape) = self.http.as_ref().and_then(|http| http.reserved_open) else {
            return false;
        };
        let (max_bytes, max_frames) = shape.limits();
        let sent = self
            .sequence
            .direction(tunnel_protocol::Direction::RelayToConnector);
        sent.last_emitted() < (max_frames - 2) as u64
            && sent.sent_bytes().saturating_add(bytes as u64) <= max_bytes as u64
    }

    pub(super) fn reserved_http(&self) -> bool {
        self.http
            .as_ref()
            .is_some_and(|http| http.reserved_open.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reclaim_requires_a_unique_offer_on_the_selected_profile() {
        let feature = http_open::RECLAIM_FEATURE.to_owned();
        let terminal_ack = http_open::TERMINAL_ACK_FEATURE.to_owned();
        for (large, features, negotiated, terminal_negotiated) in [
            (
                false,
                vec![feature.clone(), terminal_ack.clone()],
                false,
                false,
            ),
            (true, vec![], false, false),
            (true, vec![terminal_ack.clone()], false, false),
            (
                true,
                vec![feature.clone(), feature.clone(), terminal_ack.clone()],
                false,
                false,
            ),
            (
                true,
                vec![feature.clone(), terminal_ack.clone(), terminal_ack.clone()],
                true,
                false,
            ),
            (true, vec![feature.clone()], true, false),
            (true, vec![feature, terminal_ack], true, true),
        ] {
            let mut window = ReclaimWindow::negotiate(large, &features);
            assert_eq!(window.enabled(), negotiated);
            assert_eq!(window.terminal_ack_enabled(), terminal_negotiated);
            assert!(!window.full(http_open::MAX_RECLAIM_PENDING - 1));
            window.retire(15);
            window.retire(12);
            assert_eq!(window.full(http_open::MAX_RECLAIM_PENDING - 2), negotiated);
            assert_eq!(window.release(&[1, 13, 16]), 0);
            assert_eq!(
                window.release(&[12, 15, 18]),
                if negotiated { 2 } else { 0 }
            );
            assert_eq!(window.release(&[12, 15]), 0);
            assert!(!window.full(http_open::MAX_RECLAIM_PENDING - 1));
        }
        assert_eq!(
            http_open::MAX_RECLAIM_PENDING,
            crate::HTTP_OPEN_SMALL_256_STREAMS * super::super::RETAINED_ECHO_STREAM_FACTOR
        );
    }

    #[test]
    fn only_negotiated_fresh_future_slots_on_the_exact_generation_are_usable() {
        let mut ack = Opened::new("anchor", "open", "session", 1, 9, "op", 32, 32);
        ack.http_open_generation = Some(1);
        let start = Instant::now();
        let mut offers = Reservations::negotiated(false);
        offers.observe(&ack, 1, start);
        assert!(offers.offer(10, 1, start).is_none());
        offers = Reservations::negotiated(true);
        offers.observe(&ack, 2, start);
        assert!(offers.offer(10, 2, start).is_none());
        offers.observe(&ack, 1, start);
        for (id, generation, elapsed, available) in [
            (9, 1, 0, false),
            (10, 1, 0, true),
            (10, 2, 0, false),
            (9 + http_open::SLOTS, 1, 499, true),
            (10 + http_open::SLOTS, 1, 1, false),
            (10, 1, 500, false),
        ] {
            assert_eq!(
                offers
                    .offer(id, generation, start + Duration::from_millis(elapsed))
                    .is_some(),
                available
            );
        }
        // Identical journal replies cannot extend the original timeout.
        offers.observe(&ack, 1, start + USE_WITHIN);
        assert!(offers.offer(10, 1, start + USE_WITHIN).is_none());
        offers.retire(14);
        ack.stream_id = 13;
        offers.observe(&ack, 1, start);
        assert!(offers.offer(14, 1, start).is_none());
        ack.stream_id = 14;
        offers.observe(&ack, 1, start);
        assert!(offers.offer(15, 1, start).is_some());
    }

    fn renewed(anchor: &str, generation: u64, stream_id: u64) -> HttpOpenOffer {
        HttpOpenOffer {
            message_id: anchor.to_owned(),
            session_id: "session".to_owned(),
            epoch: 1,
            generation,
            stream_id,
        }
    }

    #[test]
    fn a_renewed_offer_is_used_only_while_the_exit_still_accepts_it() {
        for (trip, usable) in [
            (Duration::from_millis(80), USE_RENEWED_WITHIN),
            (SHORT_TRIP, USE_RENEWED_WITHIN),
            (SHORT_TRIP + Duration::from_millis(1), USE_WITHIN),
        ] {
            // The trip, the wait and a catalog read fit in the exit's clock.
            assert!(trip + usable + Duration::from_millis(300) < http_open::MAX_LIFETIME);
            let start = Instant::now();
            let mut offers = Reservations::negotiated(true).with_renewal(true);
            assert!(!offers.called(9, start), "nobody came back yet");
            let mut ack = Opened::new("opened", "open", "session", 1, 9, "op", 32, 32);
            ack.http_open_generation = Some(1);
            offers.observe(&ack, 1, start + trip);
            let arrived = start + trip + Duration::from_secs(1);
            offers.observe_renewed(&renewed("renewed", 1, 9), 1, arrived);
            let last = arrived + usable - Duration::from_millis(1);
            assert_eq!(offers.offer(10, 1, last), Some(("renewed", arrived)));
            assert!(offers.offer(10, 1, arrived + usable).is_none());
            assert!(offers.offer(9, 1, last).is_none(), "a used ID stays used");
            assert!(offers.offer(10, 2, last).is_none());
        }
        // With no measured trip the old limit holds.
        let start = Instant::now();
        let mut offers = Reservations::negotiated(true).with_renewal(true);
        offers.observe_renewed(&renewed("renewed", 1, 9), 1, start);
        assert!(offers.offer(10, 1, start).is_some());
        assert!(offers.offer(10, 1, start + USE_WITHIN).is_none());
    }

    #[test]
    fn a_renewed_offer_from_before_a_handover_or_of_an_old_generation_is_dropped() {
        let start = Instant::now();
        let mut offers = Reservations::negotiated(true).with_renewal(true);
        offers.retire(14);
        offers.observe_renewed(&renewed("late", 1, 13), 1, start);
        assert!(offers.offer(14, 1, start).is_none());
        offers.observe_renewed(&renewed("old", 1, 14), 2, start);
        assert!(offers.offer(15, 1, start).is_none());
        assert!(offers.offer(15, 2, start).is_none());
        offers.observe_renewed(&renewed("new", 2, 14), 2, start);
        assert!(offers.offer(15, 2, start).is_some());
        // The switch survives the handover, with the measured trip.
        assert!(offers.renews());
        // Without the feature no such offer counts.
        let mut plain = Reservations::negotiated(true);
        plain.observe_renewed(&renewed("new", 1, 14), 1, start);
        assert!(plain.offer(15, 1, start).is_none());
        assert!(!Reservations::negotiated(false).with_renewal(true).renews());
    }

    #[test]
    fn only_a_caller_who_comes_back_has_the_exit_go_on() {
        let start = Instant::now();
        let mut offers = Reservations::negotiated(true).with_renewal(true);
        assert!(!offers.called(1, start));
        let soon = start + http_open::RENEW_FOR - Duration::from_millis(1);
        assert!(offers.called(2, soon));
        assert!(!offers.called(3, soon + http_open::RENEW_FOR));
        assert!(!Reservations::negotiated(true).called(1, start));
    }

    #[test]
    fn the_relay_follows_a_bounded_number_of_exits() {
        let start = Instant::now();
        let mut warm = WarmExits::default();
        let exits = 20_000_usize;
        for exit in 0..exits {
            assert_eq!(warm.ask(&exit, start), exit < MAX_WARM_EXITS);
        }
        assert_eq!(warm.until.len(), MAX_WARM_EXITS);
        assert!(warm.holds(&0, start) && !warm.holds(&MAX_WARM_EXITS, start));
        // One that is still in use keeps its place. The others give theirs up.
        let later = start + http_open::RENEW_FOR;
        assert!(warm.ask(&0, later));
        let end = start + http_open::RENEW_FOR + http_open::MAX_LIFETIME;
        assert!(
            !warm.holds(&1, end),
            "an offer after that was not asked for"
        );
        for exit in MAX_WARM_EXITS..exits {
            warm.ask(&exit, end);
        }
        assert_eq!(warm.until.len(), MAX_WARM_EXITS);
        assert!(warm.holds(&0, end) && warm.holds(&MAX_WARM_EXITS, end));
        // A session that ends gives its place back at once.
        warm.forget(&0);
        assert!(!warm.holds(&0, end));
        assert!(warm.ask(&(exits + 1), end));
    }

    #[test]
    fn post_hints_require_matched_credit_exact_length_and_large_profile() {
        for (len, window, large, allowed) in [
            (0, 86016, true, false),
            (65537, 86016, true, false),
            (65536, 86015, true, false),
            (65536, 86016, false, false),
            (65536, 86016, true, true),
            (1, 131072, true, true),
        ] {
            let mut open = Open::new(
                "id",
                "s",
                1,
                2,
                "op",
                "service",
                "http_forward",
                window,
                window,
            );
            open.metadata.insert("body_length".into(), "0".into());
            let shape = HttpOpening::FixedPost(len).set_hint(&mut open, large);
            assert_eq!(
                shape,
                allowed.then_some(http_open::InitialRequest::FixedPost(len as usize))
            );
            assert_eq!(
                open.metadata.contains_key(http_open::POST_BYTES_KEY),
                allowed
            );
            assert!(!open.metadata.contains_key(http_open::BODYLESS_READ_KEY));
        }
    }

    #[test]
    fn larger_posts_need_the_upload_profile_and_keep_it_across_rotation() {
        use http_open::Profile::{Small256, Small256Uploads, Standard};
        let window = 1024 * 1024;
        for (len, profile, allowed) in [
            (1 << 20, Standard, false),
            (1 << 20, Small256, false),
            (65_537, Small256Uploads, true),
            (1 << 30, Small256Uploads, true),
        ] {
            let mut open = Open::new("id", "s", 1, 2, "op", "svc", "http_forward", window, window);
            open.metadata.insert("body_length".into(), "0".into());
            let shape = HttpOpening::FixedPost(len).set_hint(&mut open, profile);
            assert_eq!(shape.is_some(), allowed);
            assert_eq!(
                open.metadata.contains_key(http_open::UPLOAD_BYTES_KEY),
                allowed
            );
            assert!(!open.metadata.contains_key(http_open::POST_BYTES_KEY));
        }
        let mut offers = Reservations::negotiated_profile(true, Small256Uploads);
        offers.retire(10);
        assert_eq!(offers.profile(), Small256Uploads);
    }

    #[test]
    fn large_profile_is_session_local_and_survives_rotation_retirement() {
        let mut ack = Opened::new("anchor", "open", "session", 1, 9, "op", 32, 32);
        ack.http_open_generation = Some(1);
        let start = Instant::now();

        let mut ordinary = Reservations::negotiated(true);
        assert!(!ordinary.large_profile());
        ordinary.observe(&ack, 1, start);
        ordinary.retire(10);
        assert!(!ordinary.large_profile());

        let mut large = Reservations::negotiated_profile(true, true);
        assert!(large.large_profile());
        large.observe(&ack, 1, start);
        large.retire(10);
        assert!(large.large_profile());
        ack.stream_id = 10;
        large.observe(&ack, 1, start);
        assert!(large.offer(11, 1, start).is_some());
    }
}
