//! Which sessions, streams and relay hops use BODY_ZSTD records, and why not.
//!
//! A stream uses them only when the relay, the exit and the service's catalog
//! record all allow it, and both relays when it is forwarded. Each decision is
//! made once, is logged with its identifiers, and is counted under a fixed
//! label. Any "no" leaves the stream on plain BODY records.

use std::sync::{
    LazyLock,
    atomic::{AtomicU64, Ordering},
};

use tunnel_http_bridge::BodyZstdRefusal;
use tunnel_protocol::HTTP_BODY_ZSTD_FEATURE;
use tunnel_transport::log_limit::RefusalLogLimiter;
use uuid::Uuid;

use crate::actor::SessionKey;
use crate::busy::BusySwitch;
use crate::peer_runtime::PeerBodyZstd;

/// Decided from HELLO, once for each device session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SessionOutcome {
    Selected,
    /// `http_body_zstd` is off at this relay.
    RelayOff,
    /// The exit has no ordered streams, so no HTTP streams either.
    NoRotation,
    NotOffered,
    /// A valid exit names the feature once.
    OfferedTwice,
}

impl SessionOutcome {
    pub(crate) const ALL: [Self; 5] = [
        Self::Selected,
        Self::RelayOff,
        Self::NoRotation,
        Self::NotOffered,
        Self::OfferedTwice,
    ];

    pub(crate) fn decide(rotation: bool, enabled: bool, features: &[String]) -> Self {
        if !enabled {
            return Self::RelayOff;
        }
        if !rotation {
            return Self::NoRotation;
        }
        match features
            .iter()
            .filter(|feature| *feature == HTTP_BODY_ZSTD_FEATURE)
            .count()
        {
            0 => Self::NotOffered,
            1 => Self::Selected,
            _ => Self::OfferedTwice,
        }
    }

    pub(crate) const fn selected(self) -> bool {
        matches!(self, Self::Selected)
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::RelayOff => "relay_off",
            Self::NoRotation => "no_rotation",
            Self::NotOffered => "not_offered",
            Self::OfferedTwice => "offered_twice",
        }
    }
}

/// Decided once for each HTTP stream, when its OPEN is built.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum StreamOutcome {
    Selected,
    /// The service did not opt in, or the forwarding relay did not ask.
    NotAllowed,
    /// The service allows it, but this device session did not select it.
    SessionOff,
    /// The exit is closer than `http_body_zstd_min_rtt_ms`.
    NearExit,
    /// This relay was busier than `http_body_zstd_max_busy_percent`.
    BusyRelay,
}

impl StreamOutcome {
    pub(crate) const ALL: [Self; 5] = [
        Self::Selected,
        Self::NotAllowed,
        Self::SessionOff,
        Self::NearExit,
        Self::BusyRelay,
    ];

    pub(crate) const fn decide(allowed: bool, session: bool, near: bool, busy: bool) -> Self {
        match (allowed, session, near, busy) {
            (false, _, _, _) => Self::NotAllowed,
            (true, false, _, _) => Self::SessionOff,
            (true, true, true, _) => Self::NearExit,
            (true, true, false, true) => Self::BusyRelay,
            (true, true, false, false) => Self::Selected,
        }
    }

    pub(crate) const fn selected(self) -> bool {
        matches!(self, Self::Selected)
    }

    pub(crate) const fn label(self) -> &'static str {
        match self {
            Self::Selected => "selected",
            Self::NotAllowed => "not_allowed",
            Self::SessionOff => "session_off",
            Self::NearExit => "near_exit",
            Self::BusyRelay => "busy_relay",
        }
    }
}

/// Whether this relay asks the owner of a forwarded call for BODY_ZSTD
/// records. Decided when the call opens, and counted once the owner answers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AskBodyZstd {
    /// The service did not opt in here, or this relay's switch is off.
    NotAllowed,
    /// This relay would ask, but has no processor time to spare.
    Busy,
    Ask,
}

impl AskBodyZstd {
    pub(crate) const fn new(allowed: bool, busy: bool) -> Self {
        match (allowed, busy) {
            (false, _) => Self::NotAllowed,
            (true, true) => Self::Busy,
            (true, false) => Self::Ask,
        }
    }

    pub(crate) const fn asks(self) -> bool {
        matches!(self, Self::Ask)
    }
}

/// Decided once at each end of a stream forwarded between relays.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HopOutcome {
    IngressSelected,
    /// The service did not opt in here, or this relay's switch is off.
    IngressNotAsked,
    /// This relay did not ask, because it was too busy.
    IngressBusy,
    /// The owner answered without the header, or is too old to know it.
    IngressDeclined,
    IngressBadHeader,
    OwnerSelected,
    /// The ingress did not ask, or is too old to.
    OwnerNotAsked,
    /// The owner's own catalog read has no opt-in for this service.
    OwnerServiceOff,
    /// The exit's session did not select it, or the exit is near.
    OwnerSessionOff,
    OwnerBadHeader,
}

impl HopOutcome {
    pub(crate) const ALL: [Self; 10] = [
        Self::IngressSelected,
        Self::IngressNotAsked,
        Self::IngressBusy,
        Self::IngressDeclined,
        Self::IngressBadHeader,
        Self::OwnerSelected,
        Self::OwnerNotAsked,
        Self::OwnerServiceOff,
        Self::OwnerSessionOff,
        Self::OwnerBadHeader,
    ];

    pub(crate) const fn at_ingress(asked: AskBodyZstd, answer: PeerBodyZstd) -> Self {
        match (asked, answer) {
            (AskBodyZstd::NotAllowed, _) => Self::IngressNotAsked,
            (AskBodyZstd::Busy, _) => Self::IngressBusy,
            (AskBodyZstd::Ask, PeerBodyZstd::V1) => Self::IngressSelected,
            (AskBodyZstd::Ask, PeerBodyZstd::Absent) => Self::IngressDeclined,
            (AskBodyZstd::Ask, PeerBodyZstd::Unexpected) => Self::IngressBadHeader,
        }
    }

    pub(crate) const fn at_owner(asked: PeerBodyZstd, service: bool, stream: bool) -> Self {
        match (asked, service, stream) {
            (PeerBodyZstd::Absent, _, _) => Self::OwnerNotAsked,
            (PeerBodyZstd::Unexpected, _, _) => Self::OwnerBadHeader,
            (PeerBodyZstd::V1, false, _) => Self::OwnerServiceOff,
            (PeerBodyZstd::V1, true, false) => Self::OwnerSessionOff,
            (PeerBodyZstd::V1, true, true) => Self::OwnerSelected,
        }
    }

    /// The `role` and `outcome` labels.
    pub(crate) const fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::IngressSelected => ("ingress", "selected"),
            Self::IngressNotAsked => ("ingress", "not_asked"),
            Self::IngressBusy => ("ingress", "busy_relay"),
            Self::IngressDeclined => ("ingress", "declined"),
            Self::IngressBadHeader => ("ingress", "bad_header"),
            Self::OwnerSelected => ("owner", "selected"),
            Self::OwnerNotAsked => ("owner", "not_asked"),
            Self::OwnerServiceOff => ("owner", "service_off"),
            Self::OwnerSessionOff => ("owner", "session_off"),
            Self::OwnerBadHeader => ("owner", "bad_header"),
        }
    }
}

/// A warning for each call that a bad record ended, so many for each reason
/// and window. A hostile exit can cause as many as it has calls.
static REFUSED_LOG: LazyLock<RefusalLogLimiter> = LazyLock::new(RefusalLogLimiter::with_defaults);

/// The call that a bad compressed record ended at this relay.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RefusedCall<'a> {
    /// As in [`crate::http_forward_diagnostics::HttpExchangeRecord`].
    pub(crate) role: &'static str,
    /// `response`: the exit made the record. `request`: the relay in front
    /// of this one did.
    pub(crate) direction: &'static str,
    pub(crate) tenant_id: Uuid,
    pub(crate) device_id: Uuid,
    /// Known only to the relay that owns the exit's session.
    pub(crate) session: Option<(&'a SessionKey, u64)>,
    /// Only for a call forwarded between relays.
    pub(crate) request_id: Option<&'a str>,
}

/// Name the peer behind a refused record. The bridge has already counted it.
pub(crate) fn log_refused_call(call: &RefusedCall<'_>, refusal: BodyZstdRefusal) {
    // The exchange log asks for every failed call.
    let unlimited = crate::http_forward_diagnostics::exchange_log_enabled();
    log_refused_call_with(&REFUSED_LOG, unlimited, call, refusal);
}

fn log_refused_call_with(
    limiter: &RefusalLogLimiter,
    unlimited: bool,
    call: &RefusedCall<'_>,
    refusal: BodyZstdRefusal,
) {
    let reason = refusal.as_str();
    let Some(suppressed) = limiter.admit(reason).or(unlimited.then_some(0)) else {
        return;
    };
    let lengths = refusal.lengths();
    tracing::warn!(
        role = call.role,
        direction = call.direction,
        reason,
        tenant_id = %call.tenant_id,
        device_id = %call.device_id,
        session_id = call.session.map(|(key, _)| key.session_id.as_str()),
        epoch = call.session.map(|(key, _)| key.epoch),
        stream_id = call.session.map(|(_, stream_id)| stream_id),
        request_id = call.request_id,
        raw_len = lengths.map(|(raw_len, _)| raw_len),
        payload_len = lengths.map(|(_, payload_len)| payload_len),
        suppressed,
        phase = "http_body_zstd_refused",
        "{}",
        refusal.advice(),
    );
}

/// The `body_zstd` label of an exchange record: the refusal if there was
/// one, or whether the call could use these records.
pub(crate) const fn exchange_label(agreed: bool, refusal: Option<BodyZstdRefusal>) -> &'static str {
    match (refusal, agreed) {
        (Some(refusal), _) => refusal.as_str(),
        (None, true) => "on",
        (None, false) => "off",
    }
}

/// One count for each outcome, in the order of its `ALL`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct OutcomeTotals {
    pub(crate) sessions: [u64; SessionOutcome::ALL.len()],
    pub(crate) streams: [u64; StreamOutcome::ALL.len()],
    pub(crate) hops: [u64; HopOutcome::ALL.len()],
}

#[derive(Debug, Default)]
pub(crate) struct Outcomes {
    sessions: [AtomicU64; SessionOutcome::ALL.len()],
    streams: [AtomicU64; StreamOutcome::ALL.len()],
    hops: [AtomicU64; HopOutcome::ALL.len()],
    busy: BusySwitch,
}

impl Outcomes {
    /// Asked before each decision.
    pub(crate) const fn busy(&self) -> &BusySwitch {
        &self.busy
    }

    pub(crate) fn session(&self, outcome: SessionOutcome, key: &SessionKey) {
        self.sessions[outcome as usize].fetch_add(1, Ordering::Relaxed);
        if outcome == SessionOutcome::OfferedTwice {
            tracing::warn!(
                tenant_id = %key.tenant_id,
                device_id = %key.device_id,
                session_id = %key.session_id,
                epoch = key.epoch,
                outcome = outcome.label(),
                phase = "http_body_zstd_session",
                "the exit named http-body-zstd-v2 more than once in HELLO, so its HTTP bodies stay uncompressed; update the exit",
            );
            return;
        }
        tracing::info!(
            tenant_id = %key.tenant_id,
            device_id = %key.device_id,
            session_id = %key.session_id,
            epoch = key.epoch,
            outcome = outcome.label(),
            phase = "http_body_zstd_session",
        );
    }

    pub(crate) fn stream(
        &self,
        outcome: StreamOutcome,
        key: &SessionKey,
        stream_id: u64,
        operation_id: &str,
    ) {
        self.streams[outcome as usize].fetch_add(1, Ordering::Relaxed);
        tracing::debug!(
            session_id = %key.session_id,
            epoch = key.epoch,
            stream_id,
            operation_id,
            outcome = outcome.label(),
            phase = "http_body_zstd_stream",
        );
    }

    pub(crate) fn hop(&self, outcome: HopOutcome, request_id: &str) {
        self.hops[outcome as usize].fetch_add(1, Ordering::Relaxed);
        let (role, label) = outcome.labels();
        if matches!(
            outcome,
            HopOutcome::IngressBadHeader | HopOutcome::OwnerBadHeader
        ) {
            tracing::warn!(
                request_id,
                role,
                outcome = label,
                phase = "http_body_zstd_hop",
                "the other relay sent an x-agent-tunnel-body-zstd header this relay does not know; run the same release on both relays",
            );
            return;
        }
        tracing::debug!(
            request_id,
            role,
            outcome = label,
            phase = "http_body_zstd_hop",
        );
    }

    pub(crate) fn totals(&self) -> OutcomeTotals {
        let read = |count: &AtomicU64| count.load(Ordering::Relaxed);
        OutcomeTotals {
            sessions: self.sessions.each_ref().map(read),
            streams: self.streams.each_ref().map(read),
            hops: self.hops.each_ref().map(read),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_needs_the_relay_switch_ordered_streams_and_one_offer() {
        let one = vec![HTTP_BODY_ZSTD_FEATURE.to_owned()];
        let two = [one.clone(), one.clone()].concat();
        // An exit from before it knew which bodies must stay plain.
        let other = vec!["http-body-zstd-v1".to_owned()];
        for (rotation, enabled, features, expected) in [
            (true, true, &one, SessionOutcome::Selected),
            (true, false, &one, SessionOutcome::RelayOff),
            (false, false, &one, SessionOutcome::RelayOff),
            (false, true, &one, SessionOutcome::NoRotation),
            (true, true, &Vec::new(), SessionOutcome::NotOffered),
            (true, true, &other, SessionOutcome::NotOffered),
            (true, true, &two, SessionOutcome::OfferedTwice),
        ] {
            let outcome = SessionOutcome::decide(rotation, enabled, features);
            assert_eq!(outcome, expected);
            assert_eq!(outcome.selected(), expected == SessionOutcome::Selected);
        }
    }

    #[test]
    fn a_stream_needs_its_service_its_session_a_distant_exit_and_a_relay_with_time() {
        for (allowed, session, near, idle) in [
            (true, true, false, StreamOutcome::Selected),
            (true, true, true, StreamOutcome::NearExit),
            (true, false, false, StreamOutcome::SessionOff),
            (true, false, true, StreamOutcome::SessionOff),
            (false, true, false, StreamOutcome::NotAllowed),
            (false, true, true, StreamOutcome::NotAllowed),
            (false, false, false, StreamOutcome::NotAllowed),
            (false, false, true, StreamOutcome::NotAllowed),
        ] {
            let decide = |busy| StreamOutcome::decide(allowed, session, near, busy);
            assert_eq!(decide(false), idle);
            // Counted as busy only where nothing else was in the way.
            let busy = if idle.selected() {
                StreamOutcome::BusyRelay
            } else {
                idle
            };
            assert_eq!(decide(true), busy);
            assert!(!busy.selected());
        }
    }

    #[test]
    fn a_hop_needs_the_question_the_service_and_the_answer() {
        use PeerBodyZstd::{Absent, Unexpected, V1};
        for (asked, answer, expected) in [
            (true, V1, HopOutcome::IngressSelected),
            (true, Absent, HopOutcome::IngressDeclined),
            (true, Unexpected, HopOutcome::IngressBadHeader),
            // An answer nobody asked for changes nothing.
            (false, V1, HopOutcome::IngressNotAsked),
            (false, Absent, HopOutcome::IngressNotAsked),
            (false, Unexpected, HopOutcome::IngressNotAsked),
        ] {
            let ask = AskBodyZstd::new(asked, false);
            assert_eq!(ask.asks(), asked);
            assert_eq!(HopOutcome::at_ingress(ask, answer), expected);
            let busy = if asked {
                HopOutcome::IngressBusy
            } else {
                HopOutcome::IngressNotAsked
            };
            let ask = AskBodyZstd::new(asked, true);
            assert!(!ask.asks());
            assert_eq!(HopOutcome::at_ingress(ask, answer), busy);
        }
        for (asked, service, stream, expected) in [
            (V1, true, true, HopOutcome::OwnerSelected),
            (V1, true, false, HopOutcome::OwnerSessionOff),
            (V1, false, false, HopOutcome::OwnerServiceOff),
            (Absent, true, false, HopOutcome::OwnerNotAsked),
            (Unexpected, true, false, HopOutcome::OwnerBadHeader),
        ] {
            assert_eq!(HopOutcome::at_owner(asked, service, stream), expected);
        }
    }

    /// A flood writes one burst, each reason has its own, and the exchange
    /// log lifts the limit.
    #[test]
    fn refused_calls_are_logged_within_a_limit_for_each_reason() {
        let mut captured = crate::actor::CapturedLog::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(captured.writer())
            .with_ansi(false)
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let limiter = RefusalLogLimiter::new(2, std::time::Duration::from_secs(3600));
        let call = RefusedCall {
            role: "ingress_remote",
            direction: "response",
            tenant_id: Uuid::from_u128(1),
            device_id: Uuid::from_u128(2),
            session: None,
            request_id: Some("request"),
        };
        let mut lines = 0;
        for (unlimited, refusal, times, more) in [
            (false, BodyZstdRefusal::Header, 5, 2),
            (false, BodyZstdRefusal::Local, 1, 1),
            (true, BodyZstdRefusal::Header, 3, 3),
        ] {
            for _ in 0..times {
                log_refused_call_with(&limiter, unlimited, &call, refusal);
            }
            lines += more;
            let text = captured.text();
            assert_eq!(
                text.matches("http_body_zstd_refused").count(),
                lines,
                "{text}"
            );
        }
    }

    #[test]
    fn an_exchange_is_labelled_with_its_refusal_first() {
        assert_eq!(exchange_label(true, None), "on");
        assert_eq!(exchange_label(false, None), "off");
        for agreed in [true, false] {
            let refusal = Some(BodyZstdRefusal::NotNegotiated);
            assert_eq!(exchange_label(agreed, refusal), "not_negotiated");
        }
    }

    #[test]
    fn every_outcome_has_its_own_count_and_label() {
        let outcomes = Outcomes::default();
        let key = SessionKey::new(crate::actor::SessionIdentity {
            tenant_id: uuid::Uuid::nil(),
            device_id: uuid::Uuid::nil(),
            session_id: "session".into(),
            epoch: 1,
        });
        for (index, outcome) in SessionOutcome::ALL.into_iter().enumerate() {
            assert_eq!(outcome as usize, index);
            (0..=index).for_each(|_| outcomes.session(outcome, &key));
        }
        for (index, outcome) in StreamOutcome::ALL.into_iter().enumerate() {
            assert_eq!(outcome as usize, index);
            (0..=index).for_each(|_| outcomes.stream(outcome, &key, 1, "operation"));
        }
        for (index, outcome) in HopOutcome::ALL.into_iter().enumerate() {
            assert_eq!(outcome as usize, index);
            (0..=index).for_each(|_| outcomes.hop(outcome, "request"));
        }
        assert_eq!(
            outcomes.totals(),
            OutcomeTotals {
                sessions: [1, 2, 3, 4, 5],
                streams: [1, 2, 3, 4, 5],
                hops: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
            }
        );
        let labels: std::collections::BTreeSet<_> = HopOutcome::ALL
            .map(HopOutcome::labels)
            .into_iter()
            .collect();
        assert_eq!(labels.len(), HopOutcome::ALL.len());
    }
}
