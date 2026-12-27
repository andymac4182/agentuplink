//! DEP-25. Both the serving and over-capacity paths report a failed
//! handshake here. No error text or peer-provided data becomes a label.

use std::sync::atomic::{AtomicU64, Ordering};

use crate::log_limit::{RefusalLogLimiter, StaticKeyRegistry};

const LISTENERS: [&str; 2] = ["consumer", "device"];

// Only the fixed labels returned by the two classifiers enter this registry.
// A library user's arbitrary listener name is never a key.
type Counts = StaticKeyRegistry<[AtomicU64; LISTENERS.len()]>;
static COUNTS: Counts = Counts::new();

/// Process-wide classified TLS refusals as (public listener, reason, count).
/// A suppressed log line still contributes one refusal.
#[must_use]
pub fn tls_refusals() -> Vec<(&'static str, &'static str, u64)> {
    snapshot(&COUNTS)
}

fn snapshot(counts: &Counts) -> Vec<(&'static str, &'static str, u64)> {
    counts
        .iter()
        .flat_map(|(reason, values)| {
            LISTENERS
                .into_iter()
                .zip(values)
                .filter_map(move |(listener, value)| {
                    let count = value.load(Ordering::Relaxed);
                    (count != 0).then_some((listener, reason, count))
                })
        })
        .collect()
}

pub(super) fn log_handshake_failure(
    limiter: &RefusalLogLimiter,
    listener: &'static str,
    error: &std::io::Error,
) -> Option<&'static str> {
    observe(&COUNTS, limiter, listener, error)
}

fn observe(
    counts: &Counts,
    limiter: &RefusalLogLimiter,
    listener: &'static str,
    error: &std::io::Error,
) -> Option<&'static str> {
    let label = super::tls_refusal_label(error).or_else(|| negotiation_label(error));
    let Some(reason) = label else {
        // An I/O error may wrap arbitrary text. Keep bare closes and other
        // unclassified failures out of the counters and bound debug logs too.
        if tracing::enabled!(tracing::Level::DEBUG)
            && let Some(suppressed) = limiter.admit("tls_unclassified")
        {
            tracing::debug!(suppressed, "TLS handshake rejected");
        }
        return None;
    };
    let listener = if let Some(index) = LISTENERS.iter().position(|name| *name == listener) {
        let values = counts.get_or_insert_with(reason, Default::default);
        let _ =
            values[index].try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
        LISTENERS[index]
    } else {
        "unnamed"
    };
    super::log_tls_refusal(limiter, listener, reason);
    Some(reason)
}

// Local negotiation errors tell us what was incompatible. A peer's alert
// reports only the alert itself. It cannot establish which algorithm failed
// or whether the peer needs a new certificate.
fn negotiation_label(error: &std::io::Error) -> Option<&'static str> {
    use rustls::{AlertDescription as Alert, Error, PeerIncompatible as Peer};
    Some(match error.get_ref()?.downcast_ref::<Error>()? {
        Error::PeerIncompatible(reason) => match reason {
            Peer::NoKxGroupsInCommon => "no_common_key_exchange",
            Peer::NoSignatureSchemesInCommon => "no_common_signature_scheme",
            Peer::NoCipherSuitesInCommon => "no_common_cipher_suite",
            Peer::Tls12NotOffered | Peer::Tls12NotOfferedOrEnabled => "no_common_tls_version",
            Peer::SupportedVersionsExtensionRequired
            | Peer::SignatureAlgorithmsExtensionRequired
            | Peer::KeyShareExtensionRequired => "required_extension_missing",
            _ => return None,
        },
        Error::AlertReceived(Alert::ProtocolVersion) => "peer_protocol_version_alert",
        Error::AlertReceived(
            Alert::HandshakeFailure
            | Alert::InsufficientSecurity
            | Alert::IllegalParameter
            | Alert::MissingExtension,
        ) => "peer_handshake_alert",
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
