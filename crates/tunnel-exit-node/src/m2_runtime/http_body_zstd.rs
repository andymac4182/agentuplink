//! The exit's side of `http-body-zstd-v2` (docs/protocol.md): what WELCOME
//! may select, which streams may use it, and the counts for the status.
//!
//! The codec and its limits are in `tunnel_http_bridge`. This file only
//! decides whether a stream's bridge gets `with_body_zstd(true)`.

use super::{ClientError, RuntimeConfig};
use crate::{HttpBodyZstdCounts, http_forward::StreamBodyZstd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tunnel_http_bridge::BodyZstdRefusal;
use tunnel_protocol::{HTTP_BODY_ZSTD_FEATURE, HTTP_BODY_ZSTD_KEY, HTTP_BODY_ZSTD_V1};

// Process totals: a refused WELCOME never becomes a session with a status.
static WELCOMES_NOT_OFFERED: AtomicU64 = AtomicU64::new(0);
static WELCOMES_DUPLICATE: AtomicU64 = AtomicU64::new(0);

/// Lines a session may write about refused records in each window.
const REFUSED_LINES: u32 = 5;
const REFUSED_WINDOW: Duration = Duration::from_secs(10);

/// Bounds what a hostile relay can write to this exit's log.
#[derive(Debug, Default)]
struct RefusedLog {
    window_started: Option<Instant>,
    written: u32,
    suppressed: u64,
}

impl RefusedLog {
    /// Some allows a line, with the number suppressed since the last one.
    fn admit(&mut self, now: Instant) -> Option<u64> {
        if self
            .window_started
            .is_none_or(|started| now.saturating_duration_since(started) >= REFUSED_WINDOW)
        {
            self.window_started = Some(now);
            self.written = 0;
        }
        if self.written >= REFUSED_LINES {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.written += 1;
        Some(std::mem::take(&mut self.suppressed))
    }
}

/// The log line for a call that a compressed request record ended. The bridge
/// has already counted the record.
fn refused_line(
    suppressed: u64,
    (session_id, epoch, stream_id): (&str, u64, u64),
    service_id: &str,
    refusal: BodyZstdRefusal,
) -> serde_json::Value {
    let lengths = refusal.lengths();
    serde_json::json!({
        "session_id": session_id,
        "epoch": epoch,
        "stream_id": stream_id,
        "service_id": service_id,
        "reason": refusal.as_str(),
        "raw_len": lengths.map(|(raw_len, _)| raw_len),
        "payload_len": lengths.map(|(_, payload_len)| payload_len),
        "suppressed": suppressed,
        "message": refusal.advice(),
    })
}

/// Whether WELCOME selected compressed HTTP bodies. An older relay omits the
/// feature, and the session then runs without it.
pub(super) fn accepted_http_body_zstd(
    config: &RuntimeConfig,
    welcome: &tunnel_protocol::Welcome,
) -> Result<bool, ClientError> {
    let listed = welcome
        .supported_features
        .iter()
        .filter(|feature| *feature == HTTP_BODY_ZSTD_FEATURE)
        .count();
    if listed == 0 {
        return Ok(false);
    }
    if !config.limits.http_body_zstd {
        WELCOMES_NOT_OFFERED.fetch_add(1, Ordering::Relaxed);
        return Err(ClientError::Protocol(format!(
            "WELCOME selected {HTTP_BODY_ZSTD_FEATURE}, which this exit did not offer; update the relay"
        )));
    }
    if listed > 1 {
        WELCOMES_DUPLICATE.fetch_add(1, Ordering::Relaxed);
        return Err(ClientError::Protocol(format!(
            "WELCOME selected {HTTP_BODY_ZSTD_FEATURE} more than once; update the relay or set limits.http_body_zstd = false on this exit"
        )));
    }
    Ok(true)
}

/// What one session negotiated, and what became of its streams' markers.
#[derive(Debug, Default)]
pub(super) struct SessionBodyZstd {
    /// The session's own fields only. `snapshot` adds the process totals.
    counts: HttpBodyZstdCounts,
    refused_log: RefusedLog,
}

impl SessionBodyZstd {
    pub(super) fn new(offered: bool, selected: bool) -> Self {
        Self {
            counts: HttpBodyZstdCounts {
                offered,
                selected,
                ..HttpBodyZstdCounts::default()
            },
            refused_log: RefusedLog::default(),
        }
    }

    /// Log a refused record on stderr, within this session's limit. With
    /// `unlimited`, log every one.
    pub(super) fn log_refused(
        &mut self,
        unlimited: bool,
        ids: (&str, u64, u64),
        service_id: &str,
        refusal: BodyZstdRefusal,
    ) {
        let admitted = self.refused_log.admit(Instant::now());
        if let Some(suppressed) = admitted.or(unlimited.then_some(0)) {
            let line = refused_line(suppressed, ids, service_id, refusal);
            eprintln!("tunnel-exit-node: http-body-zstd-refused {line}");
        }
    }

    /// Decide for one new HTTP stream, and count the outcome.
    pub(super) fn open(&mut self, open: &tunnel_protocol::Open) -> StreamBodyZstd {
        let marker = open.metadata.get(HTTP_BODY_ZSTD_KEY).map(String::as_str);
        let decision = classify(self.counts.selected, marker);
        let count = match decision {
            StreamBodyZstd::Off => &mut self.counts.streams_off,
            StreamBodyZstd::On => &mut self.counts.streams_on,
            StreamBodyZstd::NotSelected => &mut self.counts.markers_not_selected,
            StreamBodyZstd::UnknownMarker => &mut self.counts.markers_unknown,
        };
        *count = count.saturating_add(1);
        decision
    }

    pub(super) fn snapshot(&self) -> HttpBodyZstdCounts {
        let totals = tunnel_http_bridge::body_zstd_totals();
        HttpBodyZstdCounts {
            welcomes_not_offered: WELCOMES_NOT_OFFERED.load(Ordering::Relaxed),
            welcomes_duplicate: WELCOMES_DUPLICATE.load(Ordering::Relaxed),
            expanded_records: totals.expand_records,
            expanded_raw_bytes: totals.expand_raw_bytes,
            expanded_wire_bytes: totals.expand_wire_bytes,
            compressed_records: totals.compress_records,
            compressed_raw_bytes: totals.compress_raw_bytes,
            compressed_wire_bytes: totals.compress_wire_bytes,
            misses_little_saving: totals.misses_little_saving,
            misses_over_ratio: totals.misses_over_ratio,
            misses_compressor_failed: totals.misses_compressor_failed,
            misses_unexpected_frame: totals.misses_unexpected_frame,
            untried_short_bodies: totals.untried_short_bodies,
            untried_compressed_types: totals.untried_compressed_types,
            untried_short_chunks: totals.untried_short_chunks,
            untried_private_bodies: totals.untried_private_bodies,
            corrupt_records: totals.corrupt_failures,
            local_failures: totals.local_failures,
            bad_headers: totals.header_failures,
            not_negotiated_records: totals.not_negotiated_failures,
            ..self.counts
        }
    }
}

fn classify(selected: bool, marker: Option<&str>) -> StreamBodyZstd {
    match (selected, marker) {
        (_, None) => StreamBodyZstd::Off,
        (false, Some(_)) => StreamBodyZstd::NotSelected,
        (true, Some(HTTP_BODY_ZSTD_V1)) => StreamBodyZstd::On,
        (true, Some(_)) => StreamBodyZstd::UnknownMarker,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stream_needs_the_session_feature_and_the_exact_marker() {
        use StreamBodyZstd::{NotSelected, Off, On, UnknownMarker};
        for (selected, marker, expected) in [
            (true, Some("v1"), On),
            (true, None, Off),
            (true, Some("v2"), UnknownMarker),
            (true, Some("V1"), UnknownMarker),
            (true, Some(""), UnknownMarker),
            (false, None, Off),
            (false, Some("v1"), NotSelected),
            (false, Some("v2"), NotSelected),
        ] {
            assert_eq!(
                classify(selected, marker),
                expected,
                "{selected} {marker:?}"
            );
        }
    }

    #[test]
    fn every_outcome_of_a_marker_has_its_own_count() {
        for selected in [true, false] {
            let mut session = SessionBodyZstd::new(true, selected);
            for marker in [None, Some("v1"), Some("v1"), Some("v2")] {
                let mut open =
                    tunnel_protocol::Open::new("m", "s", 1, 1, "op", "svc", "http_forward", 1, 1);
                if let Some(marker) = marker {
                    open.metadata
                        .insert(HTTP_BODY_ZSTD_KEY.into(), marker.into());
                }
                let _ = session.open(&open);
            }
            let counts = session.snapshot();
            assert_eq!((counts.offered, counts.selected), (true, selected));
            let streams = [
                counts.streams_off,
                counts.streams_on,
                counts.markers_not_selected,
                counts.markers_unknown,
            ];
            let expected = if selected { [1, 2, 0, 1] } else { [1, 0, 3, 0] };
            assert_eq!(streams, expected);
        }
    }

    #[test]
    fn a_refused_record_is_logged_with_its_ids_within_a_limit() {
        let corrupt = BodyZstdRefusal::Corrupt {
            raw_len: 4096,
            payload_len: 300,
        };
        assert_eq!(
            refused_line(2, ("session", 7, 3), "service", corrupt),
            serde_json::json!({
                "session_id": "session",
                "epoch": 7,
                "stream_id": 3,
                "service_id": "service",
                "reason": "corrupt",
                "raw_len": 4096,
                "payload_len": 300,
                "suppressed": 2,
                "message": corrupt.advice(),
            })
        );
        let header = refused_line(0, ("session", 7, 3), "service", BodyZstdRefusal::Header);
        assert_eq!(header["raw_len"], serde_json::Value::Null);

        let mut log = RefusedLog::default();
        let start = Instant::now();
        let written = (0..100).filter(|_| log.admit(start).is_some()).count();
        assert_eq!(written, REFUSED_LINES as usize);
        let later = start + REFUSED_WINDOW;
        assert_eq!(log.admit(later), Some(100 - u64::from(REFUSED_LINES)));
        assert_eq!(log.admit(later), Some(0));
    }

    #[test]
    fn welcome_may_select_only_one_offered_feature() {
        let before = SessionBodyZstd::default().snapshot();
        for (offered, listed, expected) in [
            (true, 0, Ok(false)),
            (true, 1, Ok(true)),
            (true, 2, Err("limits.http_body_zstd = false")),
            (false, 0, Ok(false)),
            (false, 1, Err("did not offer")),
            (false, 2, Err("did not offer")),
        ] {
            let mut config = RuntimeConfig::default();
            config.limits.http_body_zstd = offered;
            let mut welcome =
                tunnel_protocol::Welcome::new("w", "h", "s", 1, 1, "c", "ticket", "reconnect");
            welcome.supported_features = vec![HTTP_BODY_ZSTD_FEATURE.to_owned(); listed];
            let result = accepted_http_body_zstd(&config, &welcome);
            match (result, expected) {
                (Ok(result), Ok(expected)) => assert_eq!(result, expected),
                // The bounded text a host sees must keep the whole message.
                (Err(error), Err(part)) => {
                    let text = error.safe_message();
                    assert!(text.contains(part), "{text}");
                    assert!(text.contains("update the relay"), "{text}");
                }
                (result, expected) => panic!("{offered} {listed}: {result:?}, not {expected:?}"),
            }
        }
        // Other tests in this process can add to the same totals.
        let after = SessionBodyZstd::default().snapshot();
        assert!(after.welcomes_not_offered >= before.welcomes_not_offered + 2);
        assert!(after.welcomes_duplicate > before.welcomes_duplicate);
    }
}
