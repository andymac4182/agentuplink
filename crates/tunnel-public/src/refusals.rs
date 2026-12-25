//! Who was turned away at a sign-in or a join, and why.
//!
//! What refuses marks its answer with a [`Reason`].  One layer around the
//! routes counts it and says so in the log, so nothing that refuses can be
//! forgotten: without a mark the status tells.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use axum::{
    extract::{Request, State},
    middleware::Next,
    response::{IntoResponse, Response},
};
use chrono::Utc;
use http::StatusCode;
use tunnel_connector::{ENROLL_PATH, JOIN_RESULT_PATH, JOINS_PATH};

use crate::tenant::Tenant;

macro_rules! reasons {
    ($($(#[$doc:meta])* $name:ident => $label:literal,)*) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum Reason { $($(#[$doc])* $name,)* }
        const REASONS: &[&str] = &[$($label,)*];
    };
}
reasons! {
    /// It took too long, was used before, or began in another browser.
    Ended => "ended",
    TooMany => "too_many",
    /// Redis, or the provider, does not answer.
    Unavailable => "unavailable",
    /// A person the tenant does not know.
    NotLetIn => "not_let_in",
    SaidNo => "said_no",
    UnknownApp => "unknown_app",
    UnknownCode => "unknown_code",
    InvitationEnded => "invitation_ended",
    PasskeyRefused => "passkey_refused",
    /// The name is taken, or the account has all it may have.
    NoAddress => "no_address",
    /// A request that cannot be read or does not follow the protocol.
    Invalid => "invalid",
    /// A credential, code or secret that does not count.
    Credential => "credential",
    /// Another machine with the same token took over.
    Replaced => "replaced",
    /// The address was ended.
    Gone => "gone",
}

const STEPS: [&str; 2] = ["sign_in", "join"];
const COUNTERS: usize = STEPS.len() * REASONS.len();
static COUNTS: [AtomicU64; COUNTERS] = [const { AtomicU64::new(0) }; COUNTERS];

/// `None` is an answer that only looks like a refusal.
#[derive(Clone, Copy)]
struct Mark(Option<Reason>);

/// Say why an answer refuses.
pub fn because(reason: impl Into<Option<Reason>>, answer: impl IntoResponse) -> Response {
    let mut answer = answer.into_response();
    answer.extensions_mut().insert(Mark(reason.into()));
    answer
}

fn reason_of(answer: &Response) -> Option<Reason> {
    if let Some(Mark(reason)) = answer.extensions().get() {
        return *reason;
    }
    match answer.status() {
        StatusCode::NOT_FOUND => None,
        StatusCode::TOO_MANY_REQUESTS => Some(Reason::TooMany),
        StatusCode::UNAUTHORIZED => Some(Reason::Credential),
        StatusCode::CONFLICT => Some(Reason::Replaced),
        StatusCode::GONE => Some(Reason::Gone),
        status if status.is_server_error() => Some(Reason::Unavailable),
        status if status.is_client_error() => Some(Reason::Invalid),
        _ => None,
    }
}

/// Around the routes of a tenant that sign in and join.
pub async fn note(State(tenant): State<Arc<Tenant>>, request: Request, next: Next) -> Response {
    let path = request.uri().path();
    let joins = [JOINS_PATH, JOIN_RESULT_PATH].contains(&path) || path.starts_with(ENROLL_PATH);
    let answer = next.run(request).await;
    if let Some(reason) = reason_of(&answer) {
        let (step, reason) = (usize::from(joins), reason as usize);
        COUNTS[step * REASONS.len() + reason].fetch_add(1, Ordering::Relaxed);
        if may_log(&LOGGED, Utc::now().timestamp().unsigned_abs()) {
            tracing::info!(
                tenant = %tenant.settings.label,
                step = STEPS[step],
                reason = REASONS[reason],
                status = answer.status().as_u16(),
                "public: refused"
            );
        }
    }
    answer
}

/// Anybody can be refused as often as they like, so the log gets this many a
/// second.  The counters have them all.
const LOGGED_PER_SECOND: u64 = 10;
/// The second, and how many it had, in the lowest eight bits.
static LOGGED: AtomicU64 = AtomicU64::new(0);

fn may_log(logged: &AtomicU64, second: u64) -> bool {
    logged
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |before| {
            if before >> 8 != second {
                Some(second << 8 | 1)
            } else {
                (before & 0xff < LOGGED_PER_SECOND).then_some(before + 1)
            }
        })
        .is_ok()
}

/// How often each came about in this process: the step, the reason, and the
/// number.
#[must_use]
pub fn counts() -> Vec<(&'static str, &'static str, u64)> {
    COUNTS
        .iter()
        .enumerate()
        .map(|(at, count)| {
            (
                STEPS[at / REASONS.len()],
                REASONS[at % REASONS.len()],
                count.load(Ordering::Relaxed),
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_counts_before_the_status() {
        let plain = |status: StatusCode| reason_of(&status.into_response());
        assert_eq!(plain(StatusCode::OK), None);
        assert_eq!(plain(StatusCode::SEE_OTHER), None);
        assert_eq!(plain(StatusCode::NOT_FOUND), None);
        assert_eq!(plain(StatusCode::BAD_REQUEST), Some(Reason::Invalid));
        assert_eq!(plain(StatusCode::GONE), Some(Reason::Gone));
        assert_eq!(
            plain(StatusCode::GATEWAY_TIMEOUT),
            Some(Reason::Unavailable)
        );
        let marked = because(Reason::PasskeyRefused, StatusCode::OK);
        assert_eq!(reason_of(&marked), Some(Reason::PasskeyRefused));
        assert_eq!(reason_of(&because(None, StatusCode::BAD_REQUEST)), None);
    }

    #[test]
    fn the_log_gets_ten_a_second() {
        let logged = AtomicU64::new(0);
        for second in [1_800_000_000, 1_800_000_001] {
            let lines = (0..300).filter(|_| may_log(&logged, second)).count();
            assert_eq!(lines, 10);
        }
    }
}
